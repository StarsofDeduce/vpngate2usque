"""Offline VPNGate fixtures and loopback OpenVPN/SOCKS5 responders."""

import base64
import os
import socket
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from unittest.mock import patch

from vpngate_usque import probe, vpngate as vg


def row(ip, uptime, fqdn="relay.example"):
    link = (f'<a href="do_openvpn.aspx?ip={ip}&amp;fqdn={fqdn}&amp;udp=1194'
            '&amp;tcp=443&amp;sid=test&amp;hid=abc">OpenVPN</a>')
    cells = ["Japan", ip, f"{uptime}<br>5 sessions Total 1,200 users",
             "123.5 Mbps<br>Ping: 31 ms Logging policy: 2 weeks", link, "", "", "", "", "9,001"]
    return "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"


CONFIG = "proto udp\nremote 192.0.2.1 1194\n<ca>\ntest\n</ca>\n"
B64 = base64.b64encode(CONFIG.encode()).decode()
CSV = ("*vpn_servers\n#HostName,IP,CountryLong,CountryShort,Uptime,Speed,Ping,NumVpnSessions,"
       "Score,Operator,OpenVPN_ConfigData_Base64\n"
       f"one,192.0.2.1,Japan,jp,43200000,60000000,20,3,123,Operator,{B64}\n"
       f"two,192.0.2.2,Japan,JP,86400000,20000000,10,1,456,Other,{B64}\n*\n")


def node(country="Japan", code="JP", **kwargs):
    return vg.VpnGateNode(country, code, "127.0.0.1", "local", 1194, 443, **kwargs)


class ParsingTests(unittest.TestCase):
    def test_rows(self):
        page = ("<tr><td>Wrong country</td>" + row("192.0.2.1", "2 days", "public-vpn-1.example")
                + row("192.0.2.2", "12 hours") + row("192.0.2.3", "45 mins")
                + row("192.0.2.3", "45 mins"))
        a, b, c = vg.parse_vpngate_html(page)
        self.assertEqual((a.country_long, a.udp_port, a.tcp_port, a.sid, a.hid),
                         ("Japan", 1194, 443, "test", "abc"))
        self.assertEqual([n.uptime_days for n in (a, b, c)], [2, .5, .03125])
        self.assertEqual((a.sessions, a.total_users, a.speed_mbps, a.ping_ms, a.score),
                         (5, 1200, 123.5, 31, 9001))
        self.assertTrue(a.is_public_academic_relay)
        self.assertFalse(b.is_public_academic_relay)
        opts = vg.FilterOptions(exclude_public_academic=True)
        self.assertEqual([n.ip for n in vg.expand_and_filter_nodes([a, b, c], opts)], [c.ip, b.ip])

    def test_api_and_merge(self):
        first, second = vg.parse_vpngate_csv(CSV)
        self.assertEqual((first.fqdn, first.country_short, first.speed_mbps, first.uptime_days,
                          first.udp_port, first.ovpn_content), ("one.opengw.net", "JP", 60, .5, 1194, CONFIG))
        page = row(first.ip, "1 day") + row("192.0.2.3", "3 hours")
        with patch.object(vg, "http_get_text", side_effect=[page, CSV]):
            enriched, inferred, extra = vg.fetch_vpngate_nodes()
        self.assertEqual((enriched.country_short, enriched.uptime_days, enriched.operator,
                          enriched.api_ovpn_b64, enriched.tcp_port), ("JP", .5, "Operator", B64, 443))
        self.assertEqual(inferred.country_short, "JP")
        self.assertEqual(extra, second)
        with patch.object(vg, "http_get_text", side_effect=[OSError(), CSV]):
            self.assertEqual(vg.fetch_vpngate_nodes(), [first, second])

    def test_aliases(self):
        for pair in ("韩国 KR", "美国 US", "日本 JP", "新加坡 SG", "德国 DE", "英国 GB", "法国 FR",
                     "加拿大 CA", "荷兰 NL", "澳大利亚 AU", "澳洲 AU", "台湾 TW", "香港 HK", "瑞士 CH",
                     "瑞典 SE", "意大利 IT", "西班牙 ES", "土耳其 TR", "墨西哥 MX", "阿根廷 AR"):
            name, code = pair.split()
            with self.subTest(name=name):
                self.assertTrue(vg.expand_and_filter_nodes([node("", code)], vg.FilterOptions([name])))
                country = vg.COUNTRY_ALIASES[name][0]
                self.assertTrue(vg.expand_and_filter_nodes([node(country, "")], vg.FilterOptions([code])))
        self.assertTrue(vg.expand_and_filter_nodes([node("United Kingdom", "GB")], vg.FilterOptions(["UK"])))
        self.assertFalse(vg.expand_and_filter_nodes([node("Australia", "AU")], vg.FilterOptions(["US"])))

    def test_expansion_and_sort(self):
        a = node(uptime_days=3, speed_mbps=80, ping_ms=20, score=9, probe_ok=True, probe_rtt_ms=8)
        b = node(uptime_days=1, speed_mbps=70, ping_ms=10, score=4, probe_ok=True, probe_rtt_ms=10)
        c = node(probe_ok=False, probe_rtt_ms=1)
        for mode, ports in [("udp", [1194]), ("tcp", [443]), ("both", [1194, 443])]:
            expanded = vg.expand_and_filter_nodes([a], vg.FilterOptions(protocol=mode))
            self.assertEqual([item.port for item in expanded], ports)
            self.assertIsNot(expanded[0], a)
        self.assertIsNone(expanded[1].probe_ok)
        for key in ("uptime", "speed", "ping", "score", "rtt"):
            items = [c, b, a]
            vg.sort_nodes(items, key)
            self.assertEqual(items, [b, a, c] if key in ("uptime", "ping") else [a, b, c], key)

    def test_presets(self):
        presets = {p.id: p for p in vg.FILTER_PRESETS}
        jp, fast, home, reset = [presets[k] for k in ("jp_fresh_udp", "fast_asia_us", "residential_udp", "all_reset")]
        self.assertTrue(all(p.label_zh and p.label_en and p.protocol == "udp" for p in presets.values()))
        self.assertEqual((jp.countries, jp.max_days, jp.exclude_public_academic), ("Japan", 7, True))
        self.assertEqual((fast.countries, fast.min_speed_mbps, fast.max_ping_ms, fast.sort_by),
                         ("JP,US,KR", 50, 100, "speed"))
        self.assertEqual((home.countries, home.max_days, home.exclude_public_academic), ("全部", 14, True))
        self.assertEqual((reset.countries, reset.max_days, reset.min_speed_mbps, reset.max_ping_ms,
                          reset.exclude_public_academic, reset.sort_by), ("全部", None, None, None, False, "uptime"))
        with self.assertRaises(FrozenInstanceError):
            jp.protocol = "tcp"


class SafetyTests(unittest.TestCase):
    def test_filename(self):
        for value in ("CON", "NUL", "prn.ovpn", "AUX .txt", "com1", "LPT9.log", "...", "\x00"):
            self.assertEqual(vg.safe_filename(value), "vpngate_node")
        self.assertEqual(vg.safe_filename(".", "NUL"), "vpngate_node")
        self.assertEqual(vg.safe_filename(" ..日本. "), "日本")
        self.assertEqual(len(vg.safe_filename("x" * 70)), 64)
        for value in ("../../etc/passwd", "..\\..\\foo:\x00\n?*", "a" * 63 + ". more"):
            self.assertNotRegex(vg.safe_filename(value), r'[\\/:*?\x00-\x1f]|\.\.|[. ]$')

    def test_preview(self):
        config = CONFIG + ("auth SHA256\ncipher AES-256-GCM\nremote ::1 443 tcp\n"
                           "auth-user-pass secret.txt\n<auth-user-pass>\nremote secret 80\nsecret\n"
                           "</auth-user-pass>\n<key>\nsecret\n</key>\nremote user:secret@host 80\n# 注释")
        info = vg.summarize_ovpn(config)
        self.assertNotIn("secret", repr(info))
        self.assertEqual(info["inline_blocks"], ["ca", "auth-user-pass", "key"])
        self.assertEqual(info["remotes"], [{"host": "192.0.2.1", "port": 1194}, {"host": "::1", "port": 443}])
        self.assertEqual((info["protocol"], info["auth"], info["cipher"]), ("udp", "SHA256", "AES-256-GCM"))
        self.assertEqual((info["size_bytes"], info["line_count"]), (len(config.encode()), len(config.splitlines())))

    @patch.object(vg.shutil, "which")
    def test_reject_inputs_before_fetch(self, which):
        for url in ("file:///etc/passwd", "ftp://example.org", "--help", "http:///", "http://[::1]evil", "https://bad\nhost"):
            with self.assertRaises(ValueError):
                vg.http_get_text(url)
        for proxy in ("file:///tmp", "http://host:65536", "--config", "http://x y", "http://x\r\n", "x\0"):
            with self.assertRaises(ValueError):
                vg.http_get_text("https://example.test", proxy)
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://bad\nhost"}):
            with self.assertRaises(ValueError):
                vg.http_get_text("https://example.test")
        which.assert_not_called()
        with self.assertRaises(ValueError):
            vg._HTTPRedirectHandler().redirect_request(None, None, 302, "", {}, "ftp://example.test")

    @patch.object(vg.shutil, "which", return_value="curl")
    @patch.object(vg.subprocess, "run")
    def test_curl_and_fallback(self, run, which):
        url = "https://example.test/?--help"
        run.return_value.returncode = 0
        run.return_value.stdout = b"ok"
        self.assertEqual(vg.http_get_text(url, "http://[::1]:8080"), "ok")
        which.assert_called_once_with("curl.exe" if os.name == "nt" else "curl")
        argv = run.call_args.args[0]
        self.assertEqual(argv[-2:], ["--", url])
        self.assertEqual(argv[argv.index("--proto-redir") + 1], "=http,https")
        self.assertFalse(run.call_args.kwargs.get("shell"))
        run.side_effect = OSError()
        with patch.object(vg.urllib.request, "build_opener") as build:
            build.return_value.open.return_value.__enter__.return_value.read.return_value = b"fallback"
            self.assertEqual(vg.http_get_text(url, ""), "fallback")
            with self.assertRaises(RuntimeError):
                vg.http_get_text(url, "socks5://localhost:1080")
            build.assert_called_once()


def read_bytes(conn, count):
    data = bytearray()
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise EOFError("incomplete request")
        data.extend(chunk)
    return bytes(data)


class ProbeTests(unittest.TestCase):
    def listener(self, family, kind):
        server = socket.socket(family, kind)
        self.addCleanup(server.close)
        server.settimeout(2)
        server.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        if kind == socket.SOCK_STREAM:
            server.listen(1)
        return server

    def answer_tcp(self, conn, opcode):
        data = read_bytes(conn, 16)
        self.assertEqual(data[:3], b"\x00\x0e\x38")
        conn.sendall(bytes([0, 1, opcode]))

    def direct(self, family, kind, opcode):
        server = self.listener(family, kind)
        host, port = server.getsockname()[:2]

        def respond():
            if kind == socket.SOCK_STREAM:
                with server.accept()[0] as conn:
                    conn.settimeout(2)
                    self.answer_tcp(conn, opcode)
            else:
                packet, peer = server.recvfrom(100)
                self.assertEqual((len(packet), packet[0]), (14, 0x38))
                server.sendto(bytes([opcode]), peer)

        call = probe.probe_openvpn_tcp_direct if kind == socket.SOCK_STREAM else probe.probe_openvpn_udp_direct
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(respond)
            result = call(host, port, timeout=2)
            future.result()
        self.assertEqual(result.ok, opcode == 0x40, result.detail)
        self.assertIsNotNone(result.rtt_ms)

    def test_ipv4_direct(self):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            for opcode in (0x40, 0x38):
                with self.subTest(kind=kind, opcode=opcode):
                    self.direct(socket.AF_INET, kind, opcode)

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_ipv6_direct(self):
        with socket.socket(socket.AF_INET6) as check:
            try:
                check.bind(("::1", 0))
            except OSError:
                self.skipTest("IPv6 loopback unavailable")
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            self.direct(socket.AF_INET6, kind, 0x40)

    def socks(self, host, address, udp):
        server = self.listener(socket.AF_INET, socket.SOCK_STREAM)
        relay = self.listener(socket.AF_INET, socket.SOCK_DGRAM)
        target = address + b"\x01\xbb"

        def respond():
            with server.accept()[0] as conn:
                conn.settimeout(2)
                self.assertEqual(read_bytes(conn, 3), b"\x05\x01\x00")
                conn.sendall(b"\x05\x00")
                request = b"\x05\x03\x00\x01" + bytes(6) if udp else b"\x05\x01\x00" + target
                self.assertEqual(read_bytes(conn, len(request)), request)
                conn.sendall(b"\x05\x00\x00\x01" + bytes(4) + relay.getsockname()[1].to_bytes(2, "big"))
                if udp:
                    packet, peer = relay.recvfrom(512)
                    self.assertEqual(packet[:-14], bytes(3) + target)
                    self.assertEqual(packet[-14], 0x38)
                    relay.sendto(bytes(3) + target + b"\x40", peer)
                else:
                    self.answer_tcp(conn, 0x40)

        call = probe.probe_openvpn_udp_socks5 if udp else probe.probe_openvpn_tcp_socks5
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(respond)
            result = call(host, 443, *server.getsockname(), timeout=2)
            future.result()
        self.assertTrue(result.ok, result.detail)

    def test_proxy_parsing(self):
        self.assertEqual(probe.parse_socks5_proxy("socks5h://[::1]:1080"), ("::1", 1080))
        self.assertEqual(probe.parse_socks5_proxy("localhost:1080"), ("localhost", 1080))
        self.assertEqual(probe.detect_probe_socks5_proxy("http://localhost:7890"), ("localhost", 7890))
        for value in ("socks5://[::1", "host:99999", "host:bad", "bad\nhost:80", "direct"):
            self.assertIsNone(probe.parse_socks5_proxy(value))
            self.assertIsNone(probe.detect_probe_socks5_proxy(value))

    def test_socks_targets(self):
        for host, address in [("::1", b"\x04" + bytes(15) + b"\x01"), ("relay.test", b"\x03\x0arelay.test"),
                              ("127.0.0.1", b"\x01\x7f\x00\x00\x01")]:
            for udp in (True, False):
                with self.subTest(host=host, udp=udp):
                    self.socks(host, address, udp)

    @patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected lookup"))
    def test_invalid_endpoints(self, lookup):
        for protocol in ("udp", "tcp"):
            for proxy in (None, ("127.0.0.1", 1080)):
                for host, port in [("bad host", 443), (":::", 443), ("127.0.0.1", 65536), ("", 1)]:
                    result = probe.probe_endpoint(host, port, protocol, proxy)
                    self.assertFalse(result.ok)
                    self.assertLess(len(result.detail), 150)
        lookup.assert_not_called()

    @patch.object(probe, "probe_endpoint")
    def test_progress(self, endpoint):
        nodes = [node(), node()]
        updates = []
        endpoint.side_effect = [probe.ProbeResult(True, 2, "ok"), OSError("bad\n" * 1000)]
        result = probe.probe_nodes_batch(nodes, workers=1, on_progress=lambda *args: updates.append(args))
        self.assertIs(result, nodes)
        self.assertEqual(updates, [(1, 2, nodes[0]), (2, 2, nodes[1])])
        self.assertEqual([item.probe_ok for item in nodes], [True, False])
        self.assertLess(len(nodes[1].probe_detail), 150)
        self.assertNotIn("\n", nodes[1].probe_detail)

    @patch.object(probe, "probe_endpoint", return_value=probe.ProbeResult(True, 1, "ok"))
    def test_cancel(self, endpoint):
        nodes = [node() for _ in range(5)]
        cancel = threading.Event()
        cancel.set()
        self.assertIs(probe.probe_nodes_batch(nodes, cancel_event=cancel), nodes)
        endpoint.assert_not_called()
        cancel.clear()
        probe.probe_nodes_batch(nodes, workers=1, cancel_event=cancel, on_progress=lambda *_: cancel.set())
        endpoint.assert_called_once()
        self.assertEqual([item.probe_ok for item in nodes], [True] + [None] * 4)

    def test_cancel_during_wait(self):
        started, cancel, release = threading.Event(), threading.Event(), threading.Event()
        nodes = [node(), node()]

        def blocked(*args):
            started.set()
            release.wait(3)
            return probe.ProbeResult(True, 1, "late")

        with patch.object(probe, "probe_endpoint", side_effect=blocked) as endpoint, ThreadPoolExecutor(1) as pool:
            future = pool.submit(probe.probe_nodes_batch, nodes, workers=1, cancel_event=cancel)
            try:
                self.assertTrue(started.wait(1))
                cancel.set()
                self.assertIs(future.result(timeout=1), nodes)
                endpoint.assert_called_once()
            finally:
                release.set()
        self.assertEqual([item.probe_ok for item in nodes], [None, None])
