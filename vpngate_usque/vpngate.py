"""VPNGate server list fetcher, HTML/CSV parser, filter, and .ovpn downloader."""

from __future__ import annotations

import base64
import csv
import html as html_lib
import ipaddress
import os
import re
import shutil
import subprocess
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

DEFAULT_BASE_URL = "https://www.vpngate.net"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Chinese / common alias mapping to VPNGate country names / ISO codes
COUNTRY_ALIASES: dict[str, tuple[str, ...]] = {
    "日本": ("japan", "jp"),
    "美国": ("united states", "us", "usa"),
    "韩国": ("korea", "kr"),
    "泰国": ("thailand", "th"),
    "越南": ("viet nam", "vietnam", "vn"),
    "俄罗斯": ("russian federation", "russia", "ru"),
    "新加坡": ("singapore", "sg"),
    "台湾": ("taiwan", "tw"),
    "香港": ("hong kong", "hk"),
    "英国": ("united kingdom", "gb", "uk"),
    "德国": ("germany", "de"),
    "法国": ("france", "fr"),
    "加拿大": ("canada", "ca"),
    "澳大利亚": ("australia", "au"),
    "澳洲": ("australia", "au"),
    "印度": ("india", "in"),
    "印尼": ("indonesia", "id"),
    "马来西亚": ("malaysia", "my"),
    "菲律宾": ("philippines", "ph"),
    "荷兰": ("netherlands", "nl"),
    "波兰": ("poland", "pl"),
    "巴西": ("brazil", "br"),
    "阿联酋": ("united arab emirates", "ae"),
    "缅甸": ("myanmar", "mm"),
    "中国": ("china", "cn"),
    "瑞士": ("switzerland", "ch"),
    "瑞典": ("sweden", "se"),
    "意大利": ("italy", "it"),
    "西班牙": ("spain", "es"),
    "土耳其": ("turkey", "türkiye", "tr"),
    "墨西哥": ("mexico", "mx"),
    "阿根廷": ("argentina", "ar"),
}
for _aliases in tuple(COUNTRY_ALIASES.values()):
    for _alias in _aliases:
        COUNTRY_ALIASES[_alias] = _aliases
        COUNTRY_ALIASES[_alias.upper()] = _aliases


@dataclass(frozen=True)
class FilterPreset:
    id: str
    label_zh: str
    label_en: str
    countries: str
    protocol: str = "udp"
    max_days: Optional[float] = None
    min_speed_mbps: Optional[float] = None
    max_ping_ms: Optional[int] = None
    exclude_public_academic: bool = False
    sort_by: str = "uptime"


FILTER_PRESETS = (
    FilterPreset("jp_fresh_udp", "日本新上线 UDP", "Japan Fresh UDP", "Japan",
                 max_days=7.0, exclude_public_academic=True),
    FilterPreset("fast_asia_us", "日美韩高速", "JP/US/KR High-Speed", "JP,US,KR",
                 min_speed_mbps=50.0, max_ping_ms=100, sort_by="speed"),
    FilterPreset("residential_udp", "仅住宅 UDP", "Residential UDP Only", "全部",
                 max_days=14.0, exclude_public_academic=True),
    FilterPreset("all_reset", "重置 / 全部", "Reset / All", "全部"),
)


@dataclass
class VpnGateNode:
    country_long: str
    country_short: str
    ip: str
    fqdn: str
    udp_port: int = 0
    tcp_port: int = 0
    sid: str = ""
    hid: str = ""
    uptime_days: Optional[float] = None
    uptime_text: str = ""
    sessions: Optional[int] = None
    total_users: Optional[int] = None
    speed_mbps: Optional[float] = None
    ping_ms: Optional[int] = None
    score: Optional[int] = None
    log_type: str = ""
    operator: str = ""
    message: str = ""
    api_ovpn_b64: str = ""
    # Selected transport for probe/export/import
    protocol: str = "udp"  # "udp" or "tcp"
    # Probe results
    probe_ok: Optional[bool] = None
    probe_rtt_ms: Optional[float] = None
    probe_detail: str = ""
    # Downloaded .ovpn content cache
    ovpn_content: Optional[str] = None

    @property
    def port(self) -> int:
        return self.udp_port if self.protocol == "udp" else self.tcp_port

    @property
    def is_public_academic_relay(self) -> bool:
        fqdn_l = self.fqdn.lower()
        op_l = self.operator.lower()
        return fqdn_l.startswith("public-vpn-") or "daiyuu nobori" in op_l

    def download_url(self, base_url: str = DEFAULT_BASE_URL, use_ip: bool = True) -> Optional[str]:
        """Build direct VPNGate .ovpn download URL (prefers IP address per video)."""
        port = self.port
        if port <= 0 or not self.sid or not self.hid:
            return None
        host = self.ip if use_ip else (self.fqdn or self.ip)
        proto_flag = "udp=1" if self.protocol == "udp" else "tcp=1"
        base = base_url.rstrip("/")
        return (
            f"{base}/common/openvpn_download.aspx"
            f"?sid={urllib.parse.quote(self.sid)}"
            f"&{proto_flag}"
            f"&host={urllib.parse.quote(host)}"
            f"&port={port}"
            f"&hid={urllib.parse.quote(self.hid)}"
            f"&/vpngate_{host}_{self.protocol}_{port}.ovpn"
        )

    def format_name(self, template: str = "{country} {ip}") -> str:
        days_str = (
            f"{self.uptime_days:.1f}"
            if self.uptime_days is not None and self.uptime_days < 1
            else (str(int(round(self.uptime_days))) if self.uptime_days is not None else "?")
        )
        name = template.format(
            country=self.country_long or self.country_short or "Unknown",
            country_short=self.country_short or "",
            ip=self.ip,
            port=self.port,
            proto=self.protocol.upper(),
            days=days_str,
            uptime=self.uptime_text or f"{days_str}d",
            fqdn=self.fqdn,
        ).strip()
        # Usque name limit is 64 characters and no control characters
        name = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", name).strip()
        if len(name) > 64:
            name = name[:64].rstrip()
        return name


@dataclass
class FilterOptions:
    countries: list[str] = field(default_factory=list)
    protocol: str = "udp"  # "udp", "tcp", "both"
    max_days: Optional[float] = None
    min_days: Optional[float] = None
    min_speed_mbps: Optional[float] = None
    max_ping_ms: Optional[int] = None
    max_sessions: Optional[int] = None
    min_score: Optional[int] = None
    exclude_public_academic: bool = False
    sort_by: str = "uptime"  # "uptime", "speed", "ping", "score", "rtt"


def safe_filename(name: str, fallback: str = "vpngate_node") -> str:
    """Return a single portable filename component, sanitizing the fallback too."""
    for candidate in (name, fallback, "vpngate_node"):
        clean = "".join(c for c in candidate if unicodedata.category(c) not in ("Cc", "Cf", "Cs"))
        clean = re.sub(r'[<>:"/\\|?*]+', "_", clean)
        clean = re.sub(r"\.{2,}", "_", clean.strip(" ."))[:64].rstrip(" .")
        stem = clean.partition(".")[0].rstrip().upper()
        if clean and not re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]", stem):
            return clean
    return "vpngate_node"


def _validated_host(host: str) -> str:
    """Normalize literal IPs and IDNA names without performing DNS lookups."""
    if not isinstance(host, str) or not host or "%" in host:
        raise ValueError("Invalid host")
    if host.startswith("[") and host.endswith("]"):
        return str(ipaddress.IPv6Address(host[1:-1]))
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    host = host.encode("idna").decode("ascii")
    labels = host.removesuffix(".").split(".")
    if (len(host) > 254 or re.fullmatch(r"[0-9.]+", host)
            or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                   for label in labels)):
        raise ValueError("Invalid host")
    return host


def summarize_ovpn(ovpn_text: str) -> dict[str, Any]:
    """Preview allowlisted directives only. Never include inline payloads or paths."""
    lines = ovpn_text.splitlines()
    result: dict[str, Any] = {
        "protocol": None, "remotes": [], "cipher": None, "auth": None,
        "inline_blocks": [], "size_bytes": len(ovpn_text.encode("utf-8")), "line_count": len(lines),
    }
    block = None
    for raw in lines:
        line = raw.strip().lstrip("\ufeff").strip()
        if block:
            if line.lower() == f"</{block}>":
                block = None
            continue
        tag = re.match(r"<([\w-]+)>", line)
        if tag:
            name = tag[1].lower()
            if name not in result["inline_blocks"]:
                result["inline_blocks"].append(name)
            if name != "connection" and not line.lower().endswith(f"</{name}>"):
                block = name
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        key, value = parts[0].lower(), parts[1]
        if key in ("proto", "cipher", "auth") and re.fullmatch(r"[\w.-]{1,64}", value):
            result["protocol" if key == "proto" else key] = value
        elif key == "remote":
            try:
                host = _validated_host(value)
            except ValueError:
                continue
            port = None
            if len(parts) > 2 and not parts[2].startswith(("#", ";")):
                if not re.fullmatch(r"[0-9]{1,5}", parts[2]) or not 1 <= int(parts[2]) <= 65535:
                    continue
                port = int(parts[2])
            result["remotes"].append({"host": host, "port": port})
    return result


def _validate_url(value: str, *, proxy: bool = False) -> None:
    message = "Invalid proxy URL" if proxy else "Expected an HTTP(S) URL"
    if not value or re.search(r"[\s\x00-\x1f\x7f-\x9f\\]", value):
        raise ValueError(message)
    schemes = ("http", "https")
    if proxy:
        schemes += ("socks", "socks4", "socks4a", "socks5", "socks5h")
        if "://" not in value:
            value = "http://" + value
    try:
        parsed = urllib.parse.urlsplit(value)
        authority = parsed.netloc.rsplit("@", 1)[-1]
        if "[" in authority and not re.fullmatch(r"\[[^]]+\](?::[0-9]+)?", authority):
            raise ValueError(message)
        if (parsed.scheme not in schemes or not parsed.hostname or parsed.port == 0
                or parsed.netloc.endswith(":") or parsed.netloc.count("@") > 1
                or (proxy and (parsed.path not in ("", "/") or parsed.query or parsed.fragment))):
            raise ValueError(message)
        _validated_host(parsed.hostname)
    except ValueError:
        raise ValueError(message) from None


class _HTTPRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def detect_http_proxy(explicit_proxy: Optional[str] = None) -> Optional[str]:
    if explicit_proxy is not None:
        val = explicit_proxy.strip()
        if val.lower() in ("", "none", "direct"):
            return None
        _validate_url(explicit_proxy, proxy=True)
        return explicit_proxy
    for env_key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        val = os.environ.get(env_key, "")
        if val:
            _validate_url(val, proxy=True)
            return val
    return None


def http_get_text(url: str, proxy: Optional[str] = None, timeout: float = 25.0) -> str:
    """Fetch text over HTTP(S). Prefers curl.exe on Windows for robust proxy/TLS handling."""
    _validate_url(url)
    if proxy:
        _validate_url(proxy, proxy=True)
    elif proxy is None:
        # Both HTTP clients may consult the environment, including on redirect.
        for key in ("http_proxy", "https_proxy", "all_proxy"):
            for spelling in (key, key.upper()):
                if os.environ.get(spelling):
                    _validate_url(os.environ[spelling], proxy=True)
    curl_path = shutil.which("curl.exe" if os.name == "nt" else "curl")
    if curl_path:
        cmd = [
            curl_path, "-q", "--globoff",
            "--proto", "=http,https", "--proto-redir", "=http,https",
            "-sSL",
            "--fail",
            "--max-time",
            str(int(max(5, timeout))),
            "-A",
            USER_AGENT,
        ]
        if proxy:
            cmd.extend(["-x", proxy])
        elif proxy == "":
            cmd.append("--noproxy")
            cmd.append("*")
        cmd.extend(["--", url])
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout + 10)
        except (OSError, subprocess.TimeoutExpired):
            pass
        else:
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout.decode("utf-8", errors="replace")

    handlers: list[urllib.request.BaseHandler] = [_HTTPRedirectHandler()]
    if proxy:
        if proxy.lower().startswith("socks") and "://" in proxy:
            raise RuntimeError("SOCKS proxy requires curl")
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    elif proxy == "":
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _strip_tags(fragment: str) -> str:
    text = re.sub(r"<[^>]+>", " ", fragment)
    return re.sub(r"\s+", " ", html_lib.unescape(text)).strip()


def _parse_uptime_text(text: str) -> tuple[Optional[float], str]:
    """Extract uptime from VPNGate HTML cell like '60 days', '19 hours', '45 mins'."""
    m = re.search(r"(\d+(?:\.\d+)?)\s*(day|days|hour|hours|min|mins|minute|minutes)\b", text, re.I)
    if not m:
        return None, ""
    val = float(m.group(1))
    unit = m.group(2).lower()
    raw = f"{m.group(1)} {m.group(2)}"
    if unit.startswith("day"):
        return val, raw
    if unit.startswith("hour"):
        return round(val / 24.0, 4), raw
    return round(val / 1440.0, 5), raw


def _parse_int(pattern: str, text: str) -> Optional[int]:
    m = re.search(pattern, text, re.I)
    if not m:
        return None
    try:
        return int(m.group(1).replace(",", ""))
    except ValueError:
        return None


def _parse_float(pattern: str, text: str) -> Optional[float]:
    m = re.search(pattern, text, re.I)
    if not m:
        return None
    try:
        return float(m.group(1).replace(",", ""))
    except ValueError:
        return None


def parse_vpngate_html(page_html: str) -> list[VpnGateNode]:
    """Parse server rows from https://www.vpngate.net/en/ HTML."""
    nodes: list[VpnGateNode] = []
    seen_keys: set[tuple[str, int, int]] = set()
    for tr in re.findall(r"<tr\b[^>]*>(?:(?!<tr\b).)*?</tr>", page_html, re.S | re.I):
        if "do_openvpn.aspx" not in tr.lower():
            continue
        m_link = re.search(r"do_openvpn\.aspx\?([^\"'<>]+)", tr, re.I)
        if not m_link:
            continue
        qs = html_lib.unescape(m_link.group(1))
        params = dict(urllib.parse.parse_qsl(qs))
        ip = params.get("ip", "").strip()
        if not ip:
            continue
        fqdn = params.get("fqdn", "").strip()
        try:
            udp_port = int(params.get("udp", "0") or 0)
        except ValueError:
            udp_port = 0
        try:
            tcp_port = int(params.get("tcp", "0") or 0)
        except ValueError:
            tcp_port = 0
        if udp_port <= 0 and tcp_port <= 0:
            continue

        dedup_key = (ip, udp_port, tcp_port)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        tds = re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S | re.I)
        if len(tds) < 10:
            continue

        country_long = _strip_tags(tds[0])
        if not country_long or "country" in country_long.lower():
            continue

        td2 = _strip_tags(tds[2])
        td3 = _strip_tags(tds[3])
        td8 = _strip_tags(tds[8])
        td9 = _strip_tags(tds[9])

        uptime_days, uptime_text = _parse_uptime_text(td2)
        sessions = _parse_int(r"([\d,]+)\s*sessions?", td2)
        total_users = _parse_int(r"Total\s*([\d,]+)\s*users?", td2)
        speed_mbps = _parse_float(r"([\d,.]+)\s*Mbps", td3)
        ping_ms = _parse_int(r"Ping:\s*([\d,]+)\s*ms", td3)
        log_match = re.search(r"Logging policy:\s*(.+)$", td3, re.I)
        log_type = log_match.group(1).strip() if log_match else ""
        score = _parse_int(r"([\d,]+)", td9)

        nodes.append(
            VpnGateNode(
                country_long=country_long,
                country_short="",
                ip=ip,
                fqdn=fqdn,
                udp_port=udp_port,
                tcp_port=tcp_port,
                sid=params.get("sid", "").strip(),
                hid=params.get("hid", "").strip(),
                uptime_days=uptime_days,
                uptime_text=uptime_text,
                sessions=sessions,
                total_users=total_users,
                speed_mbps=speed_mbps,
                ping_ms=ping_ms,
                score=score,
                log_type=log_type,
                operator=td8,
                protocol="udp" if udp_port > 0 else "tcp",
            )
        )
    return nodes


def parse_vpngate_csv(csv_text: str) -> list[VpnGateNode]:
    """Parse official CSV from https://www.vpngate.net/api/iphone/."""
    lines = [ln for ln in csv_text.splitlines() if ln.strip() and not ln.startswith("*")]
    if not lines:
        return []
    lines[0] = lines[0].lstrip("#")
    reader = csv.DictReader(lines)
    nodes: list[VpnGateNode] = []
    for row in reader:
        ip = (row.get("IP") or "").strip()
        b64 = (row.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not ip or not b64:
            continue
        try:
            ovpn = base64.b64decode(b64).decode("utf-8", errors="ignore")
        except Exception:
            continue
        m_proto = re.search(r"(?m)^\s*proto\s+(\S+)", ovpn)
        m_remote = re.search(r"(?m)^\s*remote\s+(\S+)\s+(\d+)", ovpn)
        if not m_remote:
            continue
        proto_str = (m_proto.group(1).lower() if m_proto else "tcp")
        port = int(m_remote.group(2))
        is_udp = "udp" in proto_str

        uptime_days: Optional[float] = None
        uptime_text = ""
        try:
            uptime_ms = int(row.get("Uptime") or 0)
            if uptime_ms > 0:
                uptime_days = round(uptime_ms / 86_400_000.0, 4)
                if uptime_days >= 1:
                    uptime_text = f"{int(round(uptime_days))} days"
                elif uptime_days * 24 >= 1:
                    uptime_text = f"{int(round(uptime_days * 24))} hours"
                else:
                    uptime_text = f"{max(1, int(round(uptime_days * 1440)))} mins"
        except ValueError:
            pass

        speed_mbps: Optional[float] = None
        try:
            spd = int(row.get("Speed") or 0)
            if spd > 0:
                speed_mbps = round(spd / 1_000_000.0, 2)
        except ValueError:
            pass

        def _opt_int(key: str) -> Optional[int]:
            v = (row.get(key) or "").strip()
            return int(v) if v.isdigit() else None

        nodes.append(
            VpnGateNode(
                country_long=(row.get("CountryLong") or "").strip(),
                country_short=(row.get("CountryShort") or "").strip().upper(),
                ip=ip,
                fqdn=f"{(row.get('HostName') or '').strip()}.opengw.net",
                udp_port=port if is_udp else 0,
                tcp_port=0 if is_udp else port,
                uptime_days=uptime_days,
                uptime_text=uptime_text,
                sessions=_opt_int("NumVpnSessions"),
                total_users=_opt_int("TotalUsers"),
                speed_mbps=speed_mbps,
                ping_ms=_opt_int("Ping"),
                score=_opt_int("Score"),
                log_type=(row.get("LogType") or "").strip(),
                operator=(row.get("Operator") or "").strip(),
                message=(row.get("Message") or "").strip(),
                api_ovpn_b64=b64,
                protocol="udp" if is_udp else "tcp",
                ovpn_content=ovpn,
            )
        )
    return nodes


def fetch_vpngate_nodes(
    base_url: str = DEFAULT_BASE_URL,
    proxy: Optional[str] = None,
    timeout: float = 25.0,
    log: Optional[Callable[[str], None]] = None,
) -> list[VpnGateNode]:
    """Fetch VPNGate servers from HTML (full UDP+TCP) enriched with CSV API metadata."""
    _validate_url(base_url)
    if proxy:
        _validate_url(proxy, proxy=True)
    base = base_url.rstrip("/")
    html_nodes: list[VpnGateNode] = []
    csv_nodes: list[VpnGateNode] = []

    if log:
        log(f"正在获取 VPNGate 列表: {base}/en/ ...")
    try:
        page_html = http_get_text(f"{base}/en/", proxy=proxy, timeout=timeout)
        html_nodes = parse_vpngate_html(page_html)
        if log:
            udp_cnt = sum(1 for n in html_nodes if n.udp_port > 0)
            tcp_cnt = sum(1 for n in html_nodes if n.tcp_port > 0)
            log(f"网页解析完成: 共 {len(html_nodes)} 个节点 (UDP: {udp_cnt}, TCP: {tcp_cnt})")
    except Exception as exc:
        if log:
            log(f"网页获取失败 ({exc})，尝试 CSV API 回退...")

    try:
        csv_text = http_get_text(f"{base}/api/iphone/", proxy=proxy, timeout=timeout)
        csv_nodes = parse_vpngate_csv(csv_text)
    except Exception as exc:
        if log and not html_nodes:
            log(f"CSV API 获取失败: {exc}")

    if not html_nodes and not csv_nodes:
        raise RuntimeError(
            f"无法从 {base} 获取 VPNGate 节点列表，请检查网络连接或代理设置。"
        )

    if not html_nodes:
        return csv_nodes

    # Enrich HTML nodes with CSV metadata (CountryShort, exact uptime, embedded ovpn fallback)
    csv_by_ip: dict[str, VpnGateNode] = {n.ip: n for n in csv_nodes}
    country_short_by_long: dict[str, str] = {
        n.country_long.lower(): n.country_short
        for n in csv_nodes
        if n.country_long and n.country_short
    }
    for node in html_nodes:
        match = csv_by_ip.get(node.ip)
        if match:
            if not node.country_short and match.country_short:
                node.country_short = match.country_short
            if match.uptime_days is not None:
                node.uptime_days = match.uptime_days
            if not node.api_ovpn_b64 and match.api_ovpn_b64:
                node.api_ovpn_b64 = match.api_ovpn_b64
            if not node.operator and match.operator:
                node.operator = match.operator
        if not node.country_short and node.country_long:
            node.country_short = country_short_by_long.get(node.country_long.lower(), "")

    # Include any extra IPs that only appeared in CSV API
    html_ips = {n.ip for n in html_nodes}
    for cnode in csv_nodes:
        if cnode.ip not in html_ips:
            html_nodes.append(cnode)

    return html_nodes


def _country_matches(node: VpnGateNode, query_items: Iterable[str]) -> bool:
    if isinstance(query_items, str):
        query_items = query_items.split(",")
    queries = [q.strip().lower() for q in query_items if q and q.strip()]
    if not queries or any(q in ("all", "*", "全部") for q in queries):
        return True
    cl = node.country_long.lower()
    cs = node.country_short.lower()
    for q in queries:
        if q in COUNTRY_ALIASES:
            if any(alias in (cs, cl) or (len(alias) > 3 and re.search(rf"\b{re.escape(alias)}\b", cl))
                   for alias in COUNTRY_ALIASES[q]):
                return True
        elif q == cs or q in cl:
            return True
    return False


def expand_and_filter_nodes(nodes: list[VpnGateNode], opts: FilterOptions) -> list[VpnGateNode]:
    """Expand nodes by requested protocol (udp/tcp/both), apply filters and sorting."""
    result: list[VpnGateNode] = []
    proto_mode = opts.protocol.lower()

    for src in nodes:
        if not _country_matches(src, opts.countries):
            continue
        if opts.exclude_public_academic and src.is_public_academic_relay:
            continue
        if opts.max_days is not None:
            if src.uptime_days is None or src.uptime_days > opts.max_days:
                continue
        if opts.min_days is not None:
            if src.uptime_days is None or src.uptime_days < opts.min_days:
                continue
        if opts.min_speed_mbps is not None:
            if src.speed_mbps is None or src.speed_mbps < opts.min_speed_mbps:
                continue
        if opts.max_ping_ms is not None:
            if src.ping_ms is None or src.ping_ms > opts.max_ping_ms:
                continue
        if opts.max_sessions is not None:
            if src.sessions is not None and src.sessions > opts.max_sessions:
                continue
        if opts.min_score is not None:
            if src.score is None or src.score < opts.min_score:
                continue

        protocols_to_emit: list[str] = []
        if proto_mode in ("udp", "both") and src.udp_port > 0:
            protocols_to_emit.append("udp")
        if proto_mode in ("tcp", "both") and src.tcp_port > 0:
            protocols_to_emit.append("tcp")

        for proto in protocols_to_emit:
            clone = VpnGateNode(
                country_long=src.country_long,
                country_short=src.country_short,
                ip=src.ip,
                fqdn=src.fqdn,
                udp_port=src.udp_port,
                tcp_port=src.tcp_port,
                sid=src.sid,
                hid=src.hid,
                uptime_days=src.uptime_days,
                uptime_text=src.uptime_text,
                sessions=src.sessions,
                total_users=src.total_users,
                speed_mbps=src.speed_mbps,
                ping_ms=src.ping_ms,
                score=src.score,
                log_type=src.log_type,
                operator=src.operator,
                message=src.message,
                api_ovpn_b64=src.api_ovpn_b64,
                protocol=proto,
                probe_ok=src.probe_ok if src.protocol == proto else None,
                probe_rtt_ms=src.probe_rtt_ms if src.protocol == proto else None,
                probe_detail=src.probe_detail if src.protocol == proto else "",
                ovpn_content=src.ovpn_content if src.protocol == proto else None,
            )
            result.append(clone)

    sort_nodes(result, opts.sort_by)
    return result


def sort_nodes(nodes: list[VpnGateNode], sort_by: str = "uptime") -> None:
    key_name = (sort_by or "uptime").lower()
    if key_name == "uptime":
        # Lowest uptime days first (per video: fresh residential IPs), then higher speed
        nodes.sort(
            key=lambda n: (
                n.uptime_days if n.uptime_days is not None else 1e9,
                -(n.speed_mbps or 0.0),
                n.ping_ms if n.ping_ms is not None else 999999,
            )
        )
    elif key_name == "speed":
        nodes.sort(key=lambda n: -(n.speed_mbps or 0.0))
    elif key_name == "ping":
        nodes.sort(key=lambda n: n.ping_ms if n.ping_ms is not None else 999999)
    elif key_name == "score":
        nodes.sort(key=lambda n: -(n.score or 0))
    elif key_name == "rtt":
        nodes.sort(
            key=lambda n: (
                0 if n.probe_ok else 1,
                n.probe_rtt_ms if n.probe_rtt_ms is not None else 999999.0,
                n.uptime_days if n.uptime_days is not None else 1e9,
            )
        )


def download_node_ovpn(
    node: VpnGateNode,
    base_url: str = DEFAULT_BASE_URL,
    proxy: Optional[str] = None,
    timeout: float = 20.0,
) -> str:
    """Download IP-based .ovpn config for the node's selected protocol (UDP/TCP)."""
    if node.ovpn_content and f"proto {node.protocol}" in node.ovpn_content and f"remote {node.ip} {node.port}" in node.ovpn_content:
        return node.ovpn_content

    url = node.download_url(base_url=base_url, use_ip=True)
    if url:
        text = http_get_text(url, proxy=proxy, timeout=timeout)
        if "<ca>" in text and "remote " in text:
            node.ovpn_content = text
            return text

    # Fallback: adapt embedded CSV API ovpn if present and rewrite remote/proto to match IP & port
    if node.api_ovpn_b64:
        ovpn = base64.b64decode(node.api_ovpn_b64).decode("utf-8", errors="ignore")
        ovpn = re.sub(r"(?m)^\s*proto\s+\S+.*$", f"proto {node.protocol}", ovpn)
        ovpn = re.sub(r"(?m)^\s*remote\s+\S+\s+\d+.*$", f"remote {node.ip} {node.port}", ovpn)
        if "<ca>" in ovpn and "remote " in ovpn:
            node.ovpn_content = ovpn
            return ovpn

    raise RuntimeError(f"无法下载 {node.ip}:{node.port} ({node.protocol.upper()}) 的 OpenVPN 配置文件")
