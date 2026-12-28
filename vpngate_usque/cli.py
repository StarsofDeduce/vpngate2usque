"""Command-line interface for VPNGate -> Usque batch filter, probe, export & import."""

from __future__ import annotations

import argparse
import re
import sys
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional

from .probe import detect_probe_socks5_proxy, probe_endpoint, probe_nodes_batch
from .usque_store import UsqueChainStore, UsqueStoreError
from .usque_clients import (
    AndroidBatchExporter,
    create_store_for_client,
    list_adb_devices,
    list_supported_clients,
    push_bundle_via_adb,
)
from .vpngate import (
    FILTER_PRESETS,
    safe_filename,
    DEFAULT_BASE_URL,
    FilterOptions,
    VpnGateNode,
    detect_http_proxy,
    download_node_ovpn,
    expand_and_filter_nodes,
    fetch_vpngate_nodes,
    safe_filename,
    sort_nodes,
)


def _fmt_uptime(node: VpnGateNode) -> str:
    if node.uptime_text:
        return node.uptime_text
    if node.uptime_days is None:
        return "-"
    if node.uptime_days >= 1:
        return f"{node.uptime_days:.1f}d"
    return f"{node.uptime_days * 24:.1f}h"


def _display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _pad(text: str, width: int, align: str = "left") -> str:
    pad_len = max(0, width - _display_width(text))
    return (" " * pad_len + text) if align == "right" else (text + " " * pad_len)


def _print_table(nodes: list[VpnGateNode], name_template: str) -> None:
    if not nodes:
        print("未找到符合筛选条件的节点。")
        return
    cols = [
        ("#", 3, "right"),
        ("导入名称", 26, "left"),
        ("端点", 21, "left"),
        ("协议", 5, "left"),
        ("运行时间", 10, "left"),
        ("速度", 8, "right"),
        ("官网Ping", 8, "right"),
        ("握手测活", 18, "left"),
    ]
    header = "  ".join(_pad(title, w, align) for title, w, align in cols)
    print(header)
    print("-" * _display_width(header))
    for idx, n in enumerate(nodes, 1):
        name = n.format_name(name_template)
        ep = f"{n.ip}:{n.port}"
        spd = f"{n.speed_mbps:.1f}M" if n.speed_mbps is not None else "-"
        ping = f"{n.ping_ms}ms" if n.ping_ms is not None else "-"
        if n.probe_ok is True:
            probe_str = f"OK {n.probe_rtt_ms:.0f}ms" if n.probe_rtt_ms is not None else "OK"
        elif n.probe_ok is False:
            probe_str = f"FAIL ({n.probe_detail})"
        else:
            probe_str = "未测"
        vals = [str(idx), name, ep, n.protocol.upper(), _fmt_uptime(n), spd, ping, probe_str]
        print("  ".join(_pad(v, w, align) for v, (_, w, align) in zip(vals, cols)))


def batch_download_ovpn(
    nodes: list[VpnGateNode],
    base_url: str,
    http_proxy: Optional[str],
    workers: int = 8,
) -> dict[tuple[str, int, str], str]:
    """Download .ovpn files concurrently. Returns map (ip, port, proto) -> ovpn_text."""
    results: dict[tuple[str, int, str], str] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(nodes) or 1))) as pool:
        fut_map = {
            pool.submit(download_node_ovpn, n, base_url, http_proxy): n
            for n in nodes
        }
        for fut in as_completed(fut_map):
            node = fut_map[fut]
            key = (node.ip, node.port, node.protocol)
            try:
                results[key] = fut.result()
            except Exception as exc:
                print(f"  [下载失败] {node.ip}:{node.port} ({node.protocol.upper()}): {exc}")
    return results


class FilterParser(argparse.ArgumentParser):
    def parse_args(self, args=None, namespace=None):
        parsed = super().parse_args(args, namespace)
        # Apply defaults after parsing so option order never changes precedence.
        preset = next(item for item in FILTER_PRESETS if item.id == (parsed.preset or "all_reset"))
        defaults = dict(country="" if preset.countries == "全部" else preset.countries,
                        proto=preset.protocol, max_days=preset.max_days,
                        min_speed=preset.min_speed_mbps, max_ping=preset.max_ping_ms,
                        exclude_public=preset.exclude_public_academic, sort=preset.sort_by)
        for key, value in defaults.items():
            if getattr(parsed, key) is None:
                setattr(parsed, key, value)
        return parsed


def build_parser() -> argparse.ArgumentParser:
    p = FilterParser(
        prog="vpngate_to_usque",
        description="VPNGate 节点批量筛选、OpenVPN 握手测活、导出 .ovpn 并自动导入 Usque 工具",
    )
    p.add_argument("--gui", action="store_true", help="启动图形界面 (Tkinter)")
    p.add_argument("--mirror", default=DEFAULT_BASE_URL, help=f"VPNGate 网址或镜像 (默认: {DEFAULT_BASE_URL})")
    p.add_argument("--proxy", default=None, help="抓取网页/下载配置用代理 (默认自动读取环境变量，传 direct 禁用)")
    p.add_argument(
        "--probe-proxy",
        default="auto",
        help="OpenVPN 握手测活用 SOCKS5 代理: auto(自动检测) / direct(直连) / socks5://127.0.0.1:7890",
    )

    p.add_argument("--target", choices=["auto", *(c.id for c in list_supported_clients())],
                   default="auto", help="Usque 客户端 (默认自动识别本机桌面系统)")
    p.add_argument("--list-clients", action="store_true", help="列出客户端、存储方式和默认路径")
    p.add_argument("--list-adb", action="store_true", help="列出 Android / Android TV 设备")
    p.add_argument("--export-android-dir", type=Path, metavar="DIR", help="导出 Android 批量导入目录")
    p.add_argument("--export-android-zip", type=Path, metavar="FILE", help="导出 Android 批量导入 ZIP")
    p.add_argument("--adb-push", action="store_true", help="通过 adb 推送配置，随后在 Usque 中批量导入")
    p.add_argument("--adb-serial", metavar="SERIAL", help="指定 adb 设备序列号")
    p.add_argument("--adb-remote-dir", metavar="PATH", default="/sdcard/Download/Usque_VPNGate",
                   help="设备目标目录 (默认 %(default)s)")

    # Filtering options
    p.add_argument("--preset", choices=[item.id for item in FILTER_PRESETS], help="筛选预设，显式参数优先")
    p.add_argument("-c", "--country", help="筛选国家/地区，逗号分隔 (如: JP,US 或 日本,美国)")
    p.add_argument("--proto", choices=("udp", "tcp", "both"), help="协议筛选 (默认: udp，与视频一致)")
    p.add_argument("--max-days", type=float, default=None, help="最大运行天数 (例如: 7 表示仅选 <=7 天的新鲜节点)")
    p.add_argument("--min-days", type=float, default=None, help="最小运行天数")
    p.add_argument("--min-speed", type=float, default=None, help="最低带宽速度 (Mbps)")
    p.add_argument("--max-ping", type=int, default=None, help="最大官网 Ping (ms)")
    p.add_argument("--max-sessions", type=int, default=None, help="最大在线会话数")
    p.add_argument("--min-score", type=int, default=None, help="最低官网评分")
    p.add_argument("--exclude-public", action=argparse.BooleanOptionalAction, default=None, help="排除筑波大学公共中继 (public-vpn-*)，优先志愿住宅节点")
    p.add_argument(
        "--sort",
        choices=("uptime", "rtt", "speed", "ping", "score"),
        default=None,
        help="排序方式 (默认: uptime 运行天数从低到高)",
    )
    p.add_argument("--limit", type=int, default=0, help="最多导出/导入多少个节点 (0 表示不限制)")

    # Probing
    p.add_argument("--probe", action="store_true", help="批量执行 OpenVPN 协议握手测活，仅保留可用节点")
    p.add_argument("--probe-timeout", type=float, default=3.0, help="单节点握手超时秒数 (默认: 3.0)")
    p.add_argument("--workers", type=int, default=20, help="并发测活线程数 (默认: 20)")

    # Naming, export & import
    p.add_argument(
        "--name-template",
        default="{country} {ip}",
        help="导入 Usque 的配置名称模板 (默认: '{country} {ip}'，如 'Japan 203.0.113.18')",
    )
    p.add_argument("--export-dir", default="", help="批量导出 .ovpn 文件到此目录")
    p.add_argument("--import-usque", action="store_true", help="自动批量导入到本机 Usque 链式代理")
    p.add_argument("--replace", action="store_true", help="若 Usque 已存在同端点/同名配置则覆盖更新 (默认跳过重复)")
    p.add_argument("--usque-dir", default="", help="Usque 数据目录 (默认随客户端选择)")
    p.add_argument("--usque-config", type=Path, metavar="PATH", help="单独指定 Usque config.json 路径")

    # Utility / management actions
    p.add_argument("--list-countries", action="store_true", help="列出当前 VPNGate 所有可用国家/地区统计")
    p.add_argument("--list-usque", action="store_true", help="列出本机 Usque 已导入的链式代理配置")
    p.add_argument("--prune-dead", action="store_true", help="测活本机 Usque 已导入的 OpenVPN 配置并删除失效节点")
    return p


def _handle_list_usque(store: UsqueChainStore) -> int:
    profiles = store.list_profiles()
    if not profiles:
        print(f"Usque ({store.profiles_dir}) 中暂无已导入的链式代理配置。")
        return 0
    print(f"Usque 数据目录: {store.data_dir} (共 {len(profiles)} 个配置)\n")
    for idx, p in enumerate(profiles, 1):
        flag = " [当前选中]" if p.is_active else ""
        proto = p.protocol.replace("openvpn_", "").upper()
        print(f"{idx:>3}. {p.name:<28}  {p.host}:{p.port} ({proto})  source={p.source}  id={p.id}{flag}")
    return 0


def _handle_prune_dead(store: UsqueChainStore, probe_proxy_arg: str, timeout: float, workers: int) -> int:
    profiles = [p for p in store.list_profiles() if p.source == "openvpn_custom"]
    if not profiles:
        print("Usque 中暂无可测活的 OpenVPN 配置。")
        return 0
    socks5 = detect_probe_socks5_proxy(probe_proxy_arg)
    print(
        f"正在测活 Usque 中的 {len(profiles)} 个 OpenVPN 配置 "
        f"(代理: {f'socks5://{socks5[0]}:{socks5[1]}' if socks5 else '直连'})..."
    )
    dead = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(profiles)))) as pool:
        futs = {pool.submit(probe_endpoint, p.host, p.port, p.protocol, socks5, timeout): p for p in profiles}
        for fut in as_completed(futs):
            p = futs[fut]
            res = fut.result()
            if res.ok:
                print(f"  [可用] {p.name} ({p.host}:{p.port}) - {res.detail}")
            else:
                print(f"  [失效] {p.name} ({p.host}:{p.port}) - {res.detail}")
                dead.append(p)

    removed = 0
    for p in dead:
        if p.is_active:
            print(f"  [跳过] {p.name} 当前正在 Usque 中选中，不自动删除。")
            continue
        try:
            if store.remove_profile(p.id):
                removed += 1
                print(f"  [已删除] {p.name} ({p.id})")
        except UsqueStoreError as exc:
            print(f"  [删除失败] {p.name}: {exc}")
    print(f"\n清理完成: 共测活 {len(profiles)} 个，失效 {len(dead)} 个，已删除 {removed} 个。")
    return 0


def _export_android(args: argparse.Namespace, profiles: list[tuple[str, str]]) -> int:
    if args.adb_push and args.export_android_dir is None:
        with TemporaryDirectory() as temp_dir:
            return _write_android_bundle(args, profiles, Path(temp_dir))
    return _write_android_bundle(args, profiles, args.export_android_dir)


def _write_android_bundle(args: argparse.Namespace, profiles: list[tuple[str, str]],
                          folder: Optional[Path]) -> int:
    if args.adb_push and folder is not None and any(
        path.suffix.lower() == ".ovpn" for path in folder.glob("*")
    ):
        raise UsqueStoreError("目录含其他 .ovpn，已取消推送。请使用空目录或省略 --export-android-dir。")
    result = AndroidBatchExporter().export_bundle(
        profiles, bundle_dir=folder, zip_path=args.export_android_zip,
    )
    if args.export_android_dir:
        print(f"Android 批量导入目录: {result.bundle_dir}")
    if result.zip_path:
        print(f"Android ZIP: {result.zip_path} ({len(result.files)} 个配置)")
    if args.adb_push and folder is not None:
        # The adapter pushes every .ovpn in its source directory.
        current = set(result.files)
        if any(p.suffix.lower() == ".ovpn" and p.name not in current for p in folder.iterdir()):
            raise UsqueStoreError("目录含其他 .ovpn，已取消推送。请使用空目录或省略 --export-android-dir。")
        push = push_bundle_via_adb(folder, serial=args.adb_serial, remote_dir=args.adb_remote_dir)
        print(f"ADB: {len(push.pushed)} 个文件已推送至 {push.remote_dir}")
        for filename, reason in push.failed.items():
            print(f"[推送失败] {filename}: {reason}", file=sys.stderr)
        if push.failed:
            return 1
    print("请在设备上打开 Usque → 链式代理 → OpenVPN → 批量导入。")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # No CLI action flags -> launch GUI automatically when invoked with no arguments
    if args.gui or (argv is None and len(sys.argv) == 1):
        from .gui import launch_gui
        launch_gui()
        return 0

    try:
        return _run(args)
    except (UsqueStoreError, OSError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1


def _run(args: argparse.Namespace) -> int:
    if args.list_clients:
        print(f"{'ID':9} {'Platform':27} {'Mode':18} Default storage")
        for client in list_supported_clients():
            mode = "Native encrypted" if client.supports_direct_store else "Batch / ADB"
            print(f"{client.id:9} {client.label_en:27} {mode:18} {client.default_data_dir_hint}")
        return 0
    if args.list_adb:
        print(f"{'Serial':24} {'State':16} {'Model':20} Product")
        for device in list_adb_devices():
            print(f"{device.serial:24} {device.state:16} {device.model:20} {device.product}")
        return 0

    android = bool(args.export_android_dir or args.export_android_zip or args.adb_push)
    if args.target == "android":
        print("AndroidKeyStore 密钥绑定设备，无法直接读写加密存储。"
              "请使用 --export-android-dir、--export-android-zip 或 --adb-push。")
        if args.list_usque or args.prune_dead or args.import_usque:
            return 2
        if not (android or args.export_dir or args.list_countries):
            return 0

    if args.list_usque or args.prune_dead or (args.import_usque and not args.list_countries):
        store = create_store_for_client(
            client_id=args.target, data_dir=Path(args.usque_dir) if args.usque_dir else None,
            config_path=args.usque_config,
        )
        if args.list_usque:
            return _handle_list_usque(store)
        if args.prune_dead:
            return _handle_prune_dead(store, args.probe_proxy, args.probe_timeout, args.workers)

    http_proxy = detect_http_proxy(args.proxy)
    nodes = fetch_vpngate_nodes(base_url=args.mirror, proxy=http_proxy, log=print)

    if args.list_countries:
        stats: dict[str, list[int]] = {}
        for n in nodes:
            key = f"{n.country_long} ({n.country_short})" if n.country_short else n.country_long
            rec = stats.setdefault(key, [0, 0, 0])
            rec[0] += 1
            if n.udp_port > 0:
                rec[1] += 1
            if n.tcp_port > 0:
                rec[2] += 1
        print(f"\n当前在线国家/地区 (共 {len(stats)} 个):")
        for k, (tot, u, t) in sorted(stats.items(), key=lambda kv: -kv[1][0]):
            print(f"  {k:<32} 总计 {tot:>3}  (UDP: {u:>3}, TCP: {t:>3})")
        return 0

    countries = [x.strip() for x in re.split(r"[,，;；\s]+", args.country) if x.strip()]
    opts = FilterOptions(
        countries=countries,
        protocol=args.proto,
        max_days=args.max_days,
        min_days=args.min_days,
        min_speed_mbps=args.min_speed,
        max_ping_ms=args.max_ping,
        max_sessions=args.max_sessions,
        min_score=args.min_score,
        exclude_public_academic=args.exclude_public,
        sort_by=args.sort,
    )
    filtered = expand_and_filter_nodes(nodes, opts)
    print(f"筛选后候选节点: {len(filtered)} 个")

    if args.probe and filtered:
        socks5 = detect_probe_socks5_proxy(args.probe_proxy)
        proxy_desc = f"socks5://{socks5[0]}:{socks5[1]}" if socks5 else "直连"
        print(f"开始 OpenVPN 协议握手测活 ({len(filtered)} 个节点, 方式: {proxy_desc}, 超时: {args.probe_timeout}s)...")
        probe_nodes_batch(filtered, socks5_proxy=socks5, timeout=args.probe_timeout, workers=args.workers)
        filtered = [n for n in filtered if n.probe_ok]
        sort_nodes(filtered, args.sort if args.sort != "uptime" else "uptime")
        print(f"握手测活通过: {len(filtered)} 个可用节点")

    if args.limit and args.limit > 0:
        filtered = filtered[: args.limit]

    print()
    _print_table(filtered, args.name_template)

    if not filtered:
        return 1 if android else 0
    if not (args.export_dir or args.import_usque or android):
        return 0

    print(f"\n正在下载 {len(filtered)} 个节点的 IP 版 .ovpn 配置...")
    ovpn_map = batch_download_ovpn(filtered, args.mirror, http_proxy)

    if args.export_dir:
        out_dir = Path(args.export_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        exported = 0
        for n in filtered:
            ovpn = ovpn_map.get((n.ip, n.port, n.protocol))
            if not ovpn:
                continue
            fname = safe_filename(n.format_name(args.name_template)) + ".ovpn"
            (out_dir / fname).write_text(ovpn, encoding="utf-8", newline="\n")
            exported += 1
        print(f"已导出 {exported} 个 .ovpn 文件至: {out_dir.resolve()}")

    if android:
        profiles = [(safe_filename(n.format_name(args.name_template)), config) for n in filtered
                    if (config := ovpn_map.get((n.ip, n.port, n.protocol)))]
        if _export_android(args, profiles):
            return 1

    if args.import_usque:
        imported = replaced = skipped = failed = 0
        print(f"\n正在导入至 Usque ({store.profiles_dir})...")
        for n in filtered:
            ovpn = ovpn_map.get((n.ip, n.port, n.protocol))
            if not ovpn:
                failed += 1
                continue
            name = n.format_name(args.name_template)
            try:
                info, status = store.import_openvpn(
                    name=name,
                    ovpn_text=ovpn,
                    dedupe=not args.replace,
                    replace_existing=args.replace,
                )
                if status == "imported":
                    imported += 1
                    print(f"  [已导入] {info.name} ({info.host}:{info.port} · {n.protocol.upper()})")
                elif status == "replaced":
                    replaced += 1
                    print(f"  [已更新] {info.name} ({info.host}:{info.port} · {n.protocol.upper()})")
                else:
                    skipped += 1
                    print(f"  [已跳过重复] {info.name} ({info.host}:{info.port})")
            except UsqueStoreError as exc:
                failed += 1
                print(f"  [导入失败] {name}: {exc}")
        print(
            f"\n批量导入完成: 新增 {imported}，更新 {replaced}，跳过重复 {skipped}，失败 {failed}。"
            "\n提示: 打开或刷新 Usque「链式代理 -> OpenVPN」即可看到导入的配置。"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
