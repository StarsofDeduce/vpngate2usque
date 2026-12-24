"""Tkinter desktop GUI for VPNGate -> Usque batch filtering, probing, export & import."""

from __future__ import annotations

import os
import re
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from .probe import detect_probe_socks5_proxy, probe_endpoint, probe_nodes_batch
from .usque_store import UsqueChainStore, UsqueProfileInfo, UsqueStoreError
from .vpngate import (
    DEFAULT_BASE_URL,
    FilterOptions,
    VpnGateNode,
    detect_http_proxy,
    download_node_ovpn,
    expand_and_filter_nodes,
    fetch_vpngate_nodes,
    sort_nodes,
)

# Dark theme palette inspired by Usque GUI
BG_MAIN = "#141416"
BG_CARD = "#1D1E22"
BG_INPUT = "#26282E"
BG_HOVER = "#2E3138"
FG_TEXT = "#EAECEF"
FG_MUTED = "#9AA0AC"
ACCENT = "#F08030"
ACCENT_HOVER = "#FF9448"
GREEN = "#35C47C"
RED = "#E05A5A"
BORDER = "#32353D"


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", name).strip()
    return cleaned or "vpngate_node"


def _fmt_uptime(node: VpnGateNode) -> str:
    if node.uptime_text:
        return node.uptime_text
    if node.uptime_days is None:
        return "-"
    if node.uptime_days >= 1:
        return f"{node.uptime_days:.1f} days"
    return f"{node.uptime_days * 24:.1f} hours"


class VpnGateUsqueApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("VPNGate -> Usque 批量筛选与导入工具")
        self.geometry("1180x760")
        self.minsize(980, 640)
        self.configure(bg=BG_MAIN)

        self.store = UsqueChainStore()
        self.all_nodes: list[VpnGateNode] = []
        self.filtered_nodes: list[VpnGateNode] = []
        self.node_by_iid: dict[str, VpnGateNode] = {}
        self.checked_iids: set[str] = set()
        self.usque_profiles: list[UsqueProfileInfo] = []
        self.usque_by_iid: dict[str, UsqueProfileInfo] = {}
        self.usque_probe_status: dict[str, tuple[Optional[bool], str]] = {}
        self._busy = False

        self._configure_styles()
        self._build_ui()
        self._init_defaults()
        self.after(200, self._refresh_usque_tab)

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=BG_MAIN, foreground=FG_TEXT, font=("Microsoft YaHei UI", 9))
        style.configure("TFrame", background=BG_MAIN)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TLabel", background=BG_MAIN, foreground=FG_TEXT)
        style.configure("Card.TLabel", background=BG_CARD, foreground=FG_TEXT)
        style.configure("Muted.TLabel", background=BG_CARD, foreground=FG_MUTED)
        style.configure("Title.TLabel", background=BG_MAIN, foreground=FG_TEXT, font=("Microsoft YaHei UI", 12, "bold"))

        style.configure("TNotebook", background=BG_MAIN, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_CARD, foreground=FG_MUTED, padding=(16, 8), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", BG_INPUT)], foreground=[("selected", ACCENT)])

        style.configure(
            "TEntry",
            fieldbackground=BG_INPUT,
            foreground=FG_TEXT,
            insertcolor=FG_TEXT,
            bordercolor=BORDER,
            lightcolor=BORDER,
            darkcolor=BORDER,
            padding=4,
        )
        style.configure(
            "TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_INPUT,
            foreground=FG_TEXT,
            arrowcolor=FG_TEXT,
            bordercolor=BORDER,
            padding=4,
        )
        style.map("TCombobox", fieldbackground=[("readonly", BG_INPUT)], foreground=[("readonly", FG_TEXT)])

        style.configure(
            "TCheckbutton",
            background=BG_CARD,
            foreground=FG_TEXT,
            indicatorbackground=BG_INPUT,
            indicatorforeground=ACCENT,
        )
        style.map("TCheckbutton", background=[("active", BG_CARD)])

        style.configure(
            "TButton",
            background=BG_INPUT,
            foreground=FG_TEXT,
            bordercolor=BORDER,
            padding=(10, 5),
        )
        style.map("TButton", background=[("active", BG_HOVER), ("disabled", BG_CARD)], foreground=[("disabled", FG_MUTED)])

        style.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="#141416",
            font=("Microsoft YaHei UI", 9, "bold"),
            bordercolor=ACCENT,
            padding=(12, 6),
        )
        style.map("Accent.TButton", background=[("active", ACCENT_HOVER), ("disabled", "#553824")])

        style.configure(
            "Treeview",
            background=BG_CARD,
            foreground=FG_TEXT,
            fieldbackground=BG_CARD,
            rowheight=26,
            bordercolor=BORDER,
            borderwidth=1,
        )
        style.configure(
            "Treeview.Heading",
            background=BG_INPUT,
            foreground=FG_TEXT,
            font=("Microsoft YaHei UI", 9, "bold"),
            relief="flat",
        )
        style.map("Treeview", background=[("selected", "#353B48")], foreground=[("selected", "#FFFFFF")])
        style.map("Treeview.Heading", background=[("active", BG_HOVER)])

        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=BG_INPUT, bordercolor=BORDER)

    def _build_ui(self) -> None:
        header = ttk.Frame(self, padding=(14, 10, 14, 4))
        header.pack(fill="x")
        ttk.Label(header, text="VPNGate → Usque 批量筛选 · 测活 · 导出 · 自动导入", style="Title.TLabel").pack(side="left")
        self.usque_path_lbl = ttk.Label(header, text=f"Usque 目录: {self.store.profiles_dir}", foreground=FG_MUTED)
        self.usque_path_lbl.pack(side="right")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(4, 6))

        self.tab_main = ttk.Frame(self.notebook)
        self.tab_usque = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_main, text="  VPNGate 筛选与批量导入  ")
        self.notebook.add(self.tab_usque, text="  Usque 已导入配置管理  ")

        self._build_main_tab()
        self._build_usque_tab()

        # Bottom status + progress + log
        bottom = ttk.Frame(self, padding=(12, 0, 12, 10))
        bottom.pack(fill="x")

        prog_row = ttk.Frame(bottom)
        prog_row.pack(fill="x", pady=(0, 4))
        self.status_var = tk.StringVar(value="就绪。点击「获取 VPNGate 列表」开始。")
        ttk.Label(prog_row, textvariable=self.status_var, foreground=ACCENT).pack(side="left")
        self.progress = ttk.Progressbar(prog_row, mode="determinate", length=260)
        self.progress.pack(side="right")

        self.log_text = tk.Text(
            bottom,
            height=5,
            bg=BG_CARD,
            fg=FG_MUTED,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Consolas", 9),
            state="disabled",
        )
        self.log_text.pack(fill="x")

    def _build_main_tab(self) -> None:
        # Row 1: Source & Proxy bar
        top_card = ttk.Frame(self.tab_main, style="Card.TFrame", padding=10)
        top_card.pack(fill="x", padx=4, pady=(8, 6))

        ttk.Label(top_card, text="VPNGate 网址:", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.mirror_var = tk.StringVar(value=DEFAULT_BASE_URL)
        ttk.Entry(top_card, textvariable=self.mirror_var, width=26).grid(row=0, column=1, padx=(4, 12))

        ttk.Label(top_card, text="抓取/下载代理:", style="Card.TLabel").grid(row=0, column=2, sticky="w")
        self.http_proxy_var = tk.StringVar()
        ttk.Entry(top_card, textvariable=self.http_proxy_var, width=22).grid(row=0, column=3, padx=(4, 12))

        ttk.Label(top_card, text="测活 SOCKS5 代理:", style="Card.TLabel").grid(row=0, column=4, sticky="w")
        self.probe_proxy_var = tk.StringVar(value="auto")
        self.probe_proxy_combo = ttk.Combobox(
            top_card,
            textvariable=self.probe_proxy_var,
            values=("auto", "direct", "socks5://127.0.0.1:7890", "socks5://127.0.0.1:1080"),
            width=22,
        )
        self.probe_proxy_combo.grid(row=0, column=5, padx=(4, 12))

        self.btn_fetch = ttk.Button(top_card, text="获取 VPNGate 列表", style="Accent.TButton", command=self._on_fetch)
        self.btn_fetch.grid(row=0, column=6, sticky="e")
        top_card.columnconfigure(6, weight=1)

        # Row 2: Filter bar
        flt_card = ttk.Frame(self.tab_main, style="Card.TFrame", padding=10)
        flt_card.pack(fill="x", padx=4, pady=(0, 6))

        ttk.Label(flt_card, text="国家/地区:", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.country_var = tk.StringVar(value="全部")
        self.country_combo = ttk.Combobox(
            flt_card,
            textvariable=self.country_var,
            values=("全部", "Japan", "United States", "Korea Republic of", "Thailand", "Viet Nam", "日本,美国"),
            width=18,
        )
        self.country_combo.grid(row=0, column=1, padx=(4, 10), sticky="w")
        self.country_var.trace_add("write", lambda *_: self._apply_filters())

        ttk.Label(flt_card, text="运行天数 ≤", style="Card.TLabel").grid(row=0, column=2, sticky="w")
        self.max_days_var = tk.StringVar(value="")
        ttk.Entry(flt_card, textvariable=self.max_days_var, width=6).grid(row=0, column=3, padx=(4, 6))
        self.max_days_var.trace_add("write", lambda *_: self._apply_filters())

        ttk.Label(flt_card, text="≥", style="Card.TLabel").grid(row=0, column=4, sticky="w")
        self.min_days_var = tk.StringVar(value="")
        ttk.Entry(flt_card, textvariable=self.min_days_var, width=5).grid(row=0, column=5, padx=(4, 10))
        self.min_days_var.trace_add("write", lambda *_: self._apply_filters())

        ttk.Label(flt_card, text="协议:", style="Card.TLabel").grid(row=0, column=6, sticky="w")
        self.proto_var = tk.StringVar(value="udp")
        proto_cb = ttk.Combobox(flt_card, textvariable=self.proto_var, values=("udp", "tcp", "both"), state="readonly", width=6)
        proto_cb.grid(row=0, column=7, padx=(4, 10))
        self.proto_var.trace_add("write", lambda *_: self._apply_filters())

        ttk.Label(flt_card, text="最低速度(Mbps):", style="Card.TLabel").grid(row=0, column=8, sticky="w")
        self.min_speed_var = tk.StringVar(value="")
        ttk.Entry(flt_card, textvariable=self.min_speed_var, width=6).grid(row=0, column=9, padx=(4, 10))
        self.min_speed_var.trace_add("write", lambda *_: self._apply_filters())

        ttk.Label(flt_card, text="最大Ping:", style="Card.TLabel").grid(row=0, column=10, sticky="w")
        self.max_ping_var = tk.StringVar(value="")
        ttk.Entry(flt_card, textvariable=self.max_ping_var, width=6).grid(row=0, column=11, padx=(4, 10))
        self.max_ping_var.trace_add("write", lambda *_: self._apply_filters())

        # Filter row 2
        ttk.Label(flt_card, text="排序:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.sort_var = tk.StringVar(value="uptime")
        sort_cb = ttk.Combobox(
            flt_card,
            textvariable=self.sort_var,
            values=("uptime", "rtt", "speed", "ping", "score"),
            state="readonly",
            width=10,
        )
        sort_cb.grid(row=1, column=1, padx=(4, 10), pady=(8, 0), sticky="w")
        self.sort_var.trace_add("write", lambda *_: self._apply_filters())

        ttk.Label(flt_card, text="导入命名模板:", style="Card.TLabel").grid(row=1, column=2, columnspan=2, sticky="w", pady=(8, 0))
        self.name_tpl_var = tk.StringVar(value="{country} {ip}")
        ttk.Entry(flt_card, textvariable=self.name_tpl_var, width=18).grid(row=1, column=4, columnspan=3, padx=(4, 8), pady=(8, 0), sticky="w")
        self.name_tpl_var.trace_add("write", lambda *_: self._update_name_preview())

        self.name_preview_lbl = ttk.Label(flt_card, text="预览: Japan 203.0.113.18", style="Muted.TLabel")
        self.name_preview_lbl.grid(row=1, column=7, columnspan=3, sticky="w", pady=(8, 0))

        self.exclude_public_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            flt_card,
            text="排除 public-vpn-*",
            variable=self.exclude_public_var,
            command=self._apply_filters,
        ).grid(row=1, column=10, columnspan=2, sticky="w", pady=(8, 0))

        # Treeview table
        tbl_frame = ttk.Frame(self.tab_main)
        tbl_frame.pack(fill="both", expand=True, padx=4, pady=(0, 6))

        cols = ("chk", "name", "country", "endpoint", "proto", "uptime", "speed", "ping", "sessions", "probe")
        self.tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", selectmode="extended")
        headings = [
            ("chk", "选", 36, "center"),
            ("name", "导入名称 (Usque)", 200, "w"),
            ("country", "国家/地区", 130, "w"),
            ("endpoint", "IP : 端口", 160, "w"),
            ("proto", "协议", 54, "center"),
            ("uptime", "运行时间", 92, "e"),
            ("speed", "速度(Mbps)", 88, "e"),
            ("ping", "官网Ping", 76, "e"),
            ("sessions", "会话", 58, "e"),
            ("probe", "OpenVPN 握手测活", 180, "w"),
        ]
        for cid, title, width, anchor in headings:
            self.tree.heading(cid, text=title, command=lambda c=cid: self._on_heading_click(c))
            self.tree.column(cid, width=width, anchor=anchor)

        self.tree.tag_configure("ok", foreground=GREEN)
        self.tree.tag_configure("fail", foreground=RED)
        self.tree.tag_configure("idle", foreground=FG_TEXT)

        ysb = ttk.Scrollbar(tbl_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ysb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")

        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<space>", self._on_tree_space)

        # Action bar
        act_bar = ttk.Frame(self.tab_main, style="Card.TFrame", padding=8)
        act_bar.pack(fill="x", padx=4, pady=(0, 4))

        ttk.Button(act_bar, text="全选", command=self._select_all).pack(side="left", padx=(0, 6))
        ttk.Button(act_bar, text="清空勾选", command=self._select_none).pack(side="left", padx=(0, 6))
        ttk.Button(act_bar, text="仅勾选测活可用", command=self._select_alive_only).pack(side="left", padx=(0, 14))

        self.count_lbl = ttk.Label(act_bar, text="共 0 个节点 | 已勾选 0 个", style="Muted.TLabel")
        self.count_lbl.pack(side="left")

        self.replace_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(act_bar, text="覆盖已有同端点", variable=self.replace_var).pack(side="right", padx=(10, 0))

        self.btn_import = ttk.Button(
            act_bar,
            text="一键批量导入 Usque",
            style="Accent.TButton",
            command=self._on_import_usque,
        )
        self.btn_import.pack(side="right", padx=(8, 0))

        self.btn_export = ttk.Button(act_bar, text="批量导出 .ovpn", command=self._on_export_ovpn)
        self.btn_export.pack(side="right", padx=(8, 0))

        self.btn_probe = ttk.Button(act_bar, text="批量测活 (OpenVPN 握手)", command=self._on_probe)
        self.btn_probe.pack(side="right", padx=(8, 0))

    def _build_usque_tab(self) -> None:
        bar = ttk.Frame(self.tab_usque, style="Card.TFrame", padding=10)
        bar.pack(fill="x", padx=4, pady=(8, 6))

        ttk.Button(bar, text="刷新 Usque 列表", command=self._refresh_usque_tab).pack(side="left", padx=(0, 8))
        self.btn_usque_probe = ttk.Button(bar, text="测活已导入 OpenVPN 节点", command=self._on_probe_usque_profiles)
        self.btn_usque_probe.pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="选中所有失效节点", command=self._select_dead_usque_profiles).pack(side="left", padx=(0, 8))
        self.btn_usque_delete = ttk.Button(bar, text="删除选中配置", command=self._on_delete_usque_profiles)
        self.btn_usque_delete.pack(side="right")

        self.usque_count_lbl = ttk.Label(bar, text="", style="Muted.TLabel")
        self.usque_count_lbl.pack(side="right", padx=(0, 12))

        tbl_frame = ttk.Frame(self.tab_usque)
        tbl_frame.pack(fill="both", expand=True, padx=4, pady=(0, 6))

        cols = ("name", "endpoint", "proto", "source", "active", "probe", "id")
        self.usque_tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", selectmode="extended")
        for cid, title, w, anc in [
            ("name", "配置名称", 220, "w"),
            ("endpoint", "IP : 端口", 170, "w"),
            ("proto", "协议", 90, "center"),
            ("source", "来源", 120, "center"),
            ("active", "状态", 90, "center"),
            ("probe", "测活结果", 220, "w"),
            ("id", "Profile UUID", 260, "w"),
        ]:
            self.usque_tree.heading(cid, text=title)
            self.usque_tree.column(cid, width=w, anchor=anc)

        self.usque_tree.tag_configure("active", foreground=GREEN)
        self.usque_tree.tag_configure("ok", foreground=GREEN)
        self.usque_tree.tag_configure("fail", foreground=RED)

        ysb = ttk.Scrollbar(tbl_frame, orient="vertical", command=self.usque_tree.yview)
        self.usque_tree.configure(yscrollcommand=ysb.set)
        self.usque_tree.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")

    def _init_defaults(self) -> None:
        hp = detect_http_proxy(None)
        if hp:
            self.http_proxy_var.set(hp)
        self._log(f"Usque 链式配置目录: {self.store.profiles_dir}")

    def _log(self, msg: str) -> None:
        def _append() -> None:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", msg + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")

        self.after(0, _append)

    def _set_status(self, msg: str, prog: Optional[float] = None) -> None:
        def _upd() -> None:
            self.status_var.set(msg)
            if prog is not None:
                self.progress["value"] = max(0.0, min(100.0, prog))

        self.after(0, _upd)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"

        def _upd() -> None:
            for btn in (self.btn_fetch, self.btn_probe, self.btn_export, self.btn_import, self.btn_usque_probe, self.btn_usque_delete):
                btn.configure(state=state)

        self.after(0, _upd)

    def _update_name_preview(self) -> None:
        tpl = self.name_tpl_var.get() or "{country} {ip}"
        sample = VpnGateNode(
            country_long="Japan",
            country_short="JP",
            ip="203.0.113.18",
            fqdn="vpn-demo.opengw.net",
            udp_port=1432,
            uptime_days=2.0,
            uptime_text="2 days",
            protocol="udp",
        )
        try:
            preview = sample.format_name(tpl)
        except Exception:
            preview = "(模板语法错误)"
        self.name_preview_lbl.configure(text=f"预览: {preview}")
        # Refresh displayed names in table
        for iid, node in self.node_by_iid.items():
            try:
                vals = list(self.tree.item(iid, "values"))
                if len(vals) >= 2:
                    vals[1] = node.format_name(tpl)
                    self.tree.item(iid, values=vals)
            except Exception:
                pass

    def _parse_float_entry(self, var: tk.StringVar) -> Optional[float]:
        s = var.get().strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            return None

    def _parse_int_entry(self, var: tk.StringVar) -> Optional[int]:
        s = var.get().strip()
        if not s:
            return None
        try:
            return int(float(s))
        except ValueError:
            return None

    def _apply_filters(self) -> None:
        if not self.all_nodes:
            return
        raw_country = self.country_var.get().strip()
        countries = (
            []
            if raw_country in ("", "全部", "all", "*")
            else [x.strip() for x in re.split(r"[,，;；]+", raw_country) if x.strip()]
        )
        opts = FilterOptions(
            countries=countries,
            protocol=self.proto_var.get() or "udp",
            max_days=self._parse_float_entry(self.max_days_var),
            min_days=self._parse_float_entry(self.min_days_var),
            min_speed_mbps=self._parse_float_entry(self.min_speed_var),
            max_ping_ms=self._parse_int_entry(self.max_ping_var),
            exclude_public_academic=self.exclude_public_var.get(),
            sort_by=self.sort_var.get() or "uptime",
        )
        self.filtered_nodes = expand_and_filter_nodes(self.all_nodes, opts)
        self._render_table(keep_checked=True)

    def _render_table(self, keep_checked: bool = False) -> None:
        prev_checked_keys = {
            (self.node_by_iid[iid].ip, self.node_by_iid[iid].port, self.node_by_iid[iid].protocol)
            for iid in self.checked_iids
            if iid in self.node_by_iid
        } if keep_checked else set()

        self.tree.delete(*self.tree.get_children())
        self.node_by_iid.clear()
        self.checked_iids.clear()

        tpl = self.name_tpl_var.get() or "{country} {ip}"
        for idx, n in enumerate(self.filtered_nodes):
            iid = f"n_{idx}"
            key = (n.ip, n.port, n.protocol)
            checked = key in prev_checked_keys
            if checked:
                self.checked_iids.add(iid)
            self.node_by_iid[iid] = n
            self.tree.insert("", "end", iid=iid, values=self._node_row_values(n, tpl, checked), tags=(self._node_tag(n),))

        self._update_count_label()

    def _node_tag(self, n: VpnGateNode) -> str:
        if n.probe_ok is True:
            return "ok"
        if n.probe_ok is False:
            return "fail"
        return "idle"

    def _node_row_values(self, n: VpnGateNode, tpl: str, checked: bool) -> tuple[str, ...]:
        try:
            display_name = n.format_name(tpl)
        except Exception:
            display_name = f"{n.country_long} {n.ip}"
        spd = f"{n.speed_mbps:.1f}" if n.speed_mbps is not None else "-"
        ping = f"{n.ping_ms} ms" if n.ping_ms is not None else "-"
        sess = str(n.sessions) if n.sessions is not None else "-"
        if n.probe_ok is True:
            probe_s = f"✓ 可用 ({n.probe_rtt_ms:.0f} ms)" if n.probe_rtt_ms is not None else "✓ 可用"
        elif n.probe_ok is False:
            probe_s = f"✗ {n.probe_detail}"
        else:
            probe_s = "未测"
        return (
            "☑" if checked else "☐",
            display_name,
            f"{n.country_long} ({n.country_short})" if n.country_short else n.country_long,
            f"{n.ip}:{n.port}",
            n.protocol.upper(),
            _fmt_uptime(n),
            spd,
            ping,
            sess,
            probe_s,
        )

    def _toggle_iid(self, iid: str) -> None:
        if iid not in self.node_by_iid:
            return
        if iid in self.checked_iids:
            self.checked_iids.remove(iid)
            mark = "☐"
        else:
            self.checked_iids.add(iid)
            mark = "☑"
        vals = list(self.tree.item(iid, "values"))
        vals[0] = mark
        self.tree.item(iid, values=vals)
        self._update_count_label()

    def _on_tree_click(self, event: tk.Event) -> None:
        col = self.tree.identify_column(event.x)
        iid = self.tree.identify_row(event.y)
        if iid and col == "#1":
            self._toggle_iid(iid)

    def _on_tree_double_click(self, event: tk.Event) -> None:
        iid = self.tree.identify_row(event.y)
        if iid:
            self._toggle_iid(iid)

    def _on_tree_space(self, _event: tk.Event) -> None:
        for iid in self.tree.selection():
            self._toggle_iid(iid)

    def _on_heading_click(self, col: str) -> None:
        mapping = {"uptime": "uptime", "speed": "speed", "ping": "ping", "probe": "rtt"}
        if col in mapping:
            self.sort_var.set(mapping[col])

    def _select_all(self) -> None:
        for iid in self.node_by_iid:
            self.checked_iids.add(iid)
            vals = list(self.tree.item(iid, "values"))
            vals[0] = "☑"
            self.tree.item(iid, values=vals)
        self._update_count_label()

    def _select_none(self) -> None:
        self.checked_iids.clear()
        for iid in self.node_by_iid:
            vals = list(self.tree.item(iid, "values"))
            vals[0] = "☐"
            self.tree.item(iid, values=vals)
        self._update_count_label()

    def _select_alive_only(self) -> None:
        self.checked_iids.clear()
        for iid, n in self.node_by_iid.items():
            ok = n.probe_ok is True
            if ok:
                self.checked_iids.add(iid)
            vals = list(self.tree.item(iid, "values"))
            vals[0] = "☑" if ok else "☐"
            self.tree.item(iid, values=vals)
        self._update_count_label()

    def _update_count_label(self) -> None:
        alive = sum(1 for n in self.filtered_nodes if n.probe_ok is True)
        self.count_lbl.configure(
            text=f"共 {len(self.filtered_nodes)} 个节点 (可用 {alive}) | 已勾选 {len(self.checked_iids)} 个"
        )

    def _target_nodes_for_action(self) -> list[VpnGateNode]:
        if self.checked_iids:
            return [self.node_by_iid[iid] for iid in self.tree.get_children() if iid in self.checked_iids]
        sel = self.tree.selection()
        if sel:
            return [self.node_by_iid[iid] for iid in sel if iid in self.node_by_iid]
        return list(self.filtered_nodes)

    def _on_fetch(self) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self._set_status("正在获取 VPNGate 节点列表...", 15)
        mirror = self.mirror_var.get().strip() or DEFAULT_BASE_URL
        raw_proxy = self.http_proxy_var.get().strip()
        proxy = None if raw_proxy.lower() in ("", "none", "direct") else raw_proxy

        def worker() -> None:
            try:
                nodes = fetch_vpngate_nodes(base_url=mirror, proxy=proxy, log=self._log)
                countries = sorted({n.country_long for n in nodes if n.country_long})

                def on_done() -> None:
                    self.all_nodes = nodes
                    self.country_combo["values"] = ["全部", *countries]
                    self._apply_filters()
                    self._set_status(f"获取成功: 共 {len(nodes)} 个服务器，当前筛选显示 {len(self.filtered_nodes)} 个。", 100)

                self.after(0, on_done)
            except Exception as exc:
                self._log(f"[错误] 获取失败: {exc}")
                self._set_status(f"获取失败: {exc}", 0)
                self.after(0, lambda: messagebox.showerror("获取失败", str(exc)))
            finally:
                self._set_busy(False)

        threading.Thread(target=worker, daemon=True).start()

    def _on_probe(self) -> None:
        if self._busy:
            return
        targets = self._target_nodes_for_action()
        if not targets:
            messagebox.showinfo("提示", "请先获取节点列表。")
            return
        self._set_busy(True)
        probe_proxy_str = self.probe_proxy_var.get().strip() or "auto"

        def worker() -> None:
            try:
                socks5 = detect_probe_socks5_proxy(probe_proxy_str)
                mode_desc = f"socks5://{socks5[0]}:{socks5[1]}" if socks5 else "直连"
                self._log(f"开始 OpenVPN 协议握手测活: {len(targets)} 个节点 (方式: {mode_desc})")
                self._set_status(f"测活中 0/{len(targets)} ({mode_desc})...", 0)

                # Map nodes to iids for live row updates
                iid_lookup = {id(n): iid for iid, n in self.node_by_iid.items()}
                tpl = self.name_tpl_var.get() or "{country} {ip}"

                def on_prog(done: int, total: int, node: VpnGateNode) -> None:
                    pct = done * 100.0 / total
                    self._set_status(f"测活中 {done}/{total} ({mode_desc})...", pct)
                    iid = iid_lookup.get(id(node))
                    if iid:
                        def upd_row() -> None:
                            if self.tree.exists(iid):
                                self.tree.item(
                                    iid,
                                    values=self._node_row_values(node, tpl, iid in self.checked_iids),
                                    tags=(self._node_tag(node),),
                                )
                                self._update_count_label()
                        self.after(0, upd_row)

                probe_nodes_batch(targets, socks5_proxy=socks5, timeout=3.2, workers=20, on_progress=on_prog)
                # Copy probe results back to all_nodes matching (ip, port, protocol)
                probed_map = {(n.ip, n.port, n.protocol): (n.probe_ok, n.probe_rtt_ms, n.probe_detail) for n in targets}
                for src in self.all_nodes:
                    k = (src.ip, src.udp_port if src.protocol == "udp" else src.tcp_port, src.protocol)
                    if k in probed_map:
                        src.probe_ok, src.probe_rtt_ms, src.probe_detail = probed_map[k]

                alive_cnt = sum(1 for n in targets if n.probe_ok is True)
                self._log(f"测活完成: {alive_cnt}/{len(targets)} 个节点 OpenVPN 握手可用。")
                self._set_status(f"测活完成: {alive_cnt}/{len(targets)} 个可用 (点击「仅勾选测活可用」可快速全选)。", 100)
                self.after(0, self._update_count_label)
            except Exception as exc:
                self._log(f"[错误] 测活异常: {exc}")
                self._set_status(f"测活异常: {exc}", 0)
            finally:
                self._set_busy(False)

        threading.Thread(target=worker, daemon=True).start()

    def _on_export_ovpn(self) -> None:
        if self._busy:
            return
        targets = [self.node_by_iid[iid] for iid in self.tree.get_children() if iid in self.checked_iids]
        if not targets:
            messagebox.showinfo("提示", "请先勾选要导出的节点（点击首列复选框或双击行）。")
            return
        out_dir = filedialog.askdirectory(title="选择导出 .ovpn 的文件夹")
        if not out_dir:
            return
        self._set_busy(True)
        mirror = self.mirror_var.get().strip() or DEFAULT_BASE_URL
        raw_proxy = self.http_proxy_var.get().strip()
        proxy = None if raw_proxy.lower() in ("", "none", "direct") else raw_proxy
        tpl = self.name_tpl_var.get() or "{country} {ip}"

        def worker() -> None:
            try:
                exported = failed = 0
                total = len(targets)
                out_path = Path(out_dir)
                for idx, node in enumerate(targets, 1):
                    self._set_status(f"正在下载并导出 {idx}/{total}: {node.ip}...", idx * 100.0 / total)
                    try:
                        ovpn = download_node_ovpn(node, base_url=mirror, proxy=proxy)
                        fname = _safe_filename(node.format_name(tpl)) + ".ovpn"
                        (out_path / fname).write_text(ovpn, encoding="utf-8", newline="\n")
                        exported += 1
                    except Exception as exc:
                        failed += 1
                        self._log(f"[导出失败] {node.ip}:{node.port}: {exc}")
                msg = f"批量导出完成: 成功 {exported} 个，失败 {failed} 个。\n目录: {out_dir}"
                self._log(msg)
                self._set_status(f"导出完成: 成功 {exported}，失败 {failed}", 100)
                self.after(0, lambda: messagebox.showinfo("导出完成", msg))
            finally:
                self._set_busy(False)

        threading.Thread(target=worker, daemon=True).start()

    def _on_import_usque(self) -> None:
        if self._busy:
            return
        targets = [self.node_by_iid[iid] for iid in self.tree.get_children() if iid in self.checked_iids]
        if not targets:
            messagebox.showinfo("提示", "请先勾选要导入 Usque 的节点（可先测活后点击「仅勾选测活可用」）。")
            return
        self._set_busy(True)
        mirror = self.mirror_var.get().strip() or DEFAULT_BASE_URL
        raw_proxy = self.http_proxy_var.get().strip()
        proxy = None if raw_proxy.lower() in ("", "none", "direct") else raw_proxy
        tpl = self.name_tpl_var.get() or "{country} {ip}"
        replace_existing = self.replace_var.get()

        def worker() -> None:
            try:
                imported = replaced = skipped = failed = 0
                total = len(targets)
                for idx, node in enumerate(targets, 1):
                    name = node.format_name(tpl)
                    self._set_status(f"正在导入 Usque {idx}/{total}: {name}...", idx * 100.0 / total)
                    try:
                        ovpn = download_node_ovpn(node, base_url=mirror, proxy=proxy)
                        info, status = self.store.import_openvpn(
                            name=name,
                            ovpn_text=ovpn,
                            dedupe=not replace_existing,
                            replace_existing=replace_existing,
                        )
                        if status == "imported":
                            imported += 1
                            self._log(f"[已导入] {info.name} ({info.host}:{info.port} · {node.protocol.upper()})")
                        elif status == "replaced":
                            replaced += 1
                            self._log(f"[已更新] {info.name} ({info.host}:{info.port} · {node.protocol.upper()})")
                        else:
                            skipped += 1
                            self._log(f"[跳过重复] {info.name} ({info.host}:{info.port})")
                    except Exception as exc:
                        failed += 1
                        self._log(f"[导入失败] {name}: {exc}")

                summary = (
                    f"批量导入 Usque 完成！\n\n"
                    f"新增导入: {imported}\n"
                    f"覆盖更新: {replaced}\n"
                    f"跳过重复: {skipped}\n"
                    f"失败: {failed}\n\n"
                    f"在 Usque 客户端打开或刷新「链式代理 -> OpenVPN」即可使用。"
                )
                self._set_status(f"导入完成: 新增 {imported} / 更新 {replaced} / 跳过 {skipped} / 失败 {failed}", 100)
                self.after(0, self._refresh_usque_tab)
                self.after(0, lambda: messagebox.showinfo("导入完成", summary))
            finally:
                self._set_busy(False)

        threading.Thread(target=worker, daemon=True).start()

    # ---------------- Usque Management Tab ----------------

    def _refresh_usque_tab(self) -> None:
        try:
            profiles = self.store.list_profiles()
        except Exception as exc:
            self._log(f"[错误] 读取 Usque 配置失败: {exc}")
            return

        self.usque_profiles = profiles
        self.usque_by_iid.clear()
        self.usque_tree.delete(*self.usque_tree.get_children())

        for p in profiles:
            iid = p.id
            self.usque_by_iid[iid] = p
            p_ok, p_msg = self.usque_probe_status.get(p.id, (None, "未测"))
            tag = "active" if p.is_active else ("ok" if p_ok is True else ("fail" if p_ok is False else ""))
            proto = p.protocol.replace("openvpn_", "").upper()
            self.usque_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    p.name,
                    f"{p.host}:{p.port}",
                    proto,
                    p.source,
                    "✓ 当前选中" if p.is_active else "",
                    p_msg,
                    p.id,
                ),
                tags=(tag,) if tag else (),
            )
        self.usque_count_lbl.configure(text=f"共 {len(profiles)} / 128 个配置")

    def _on_probe_usque_profiles(self) -> None:
        if self._busy:
            return
        targets = [p for p in self.usque_profiles if p.source == "openvpn_custom"]
        if not targets:
            messagebox.showinfo("提示", "Usque 中暂无 OpenVPN 配置。")
            return
        self._set_busy(True)
        probe_proxy_str = self.probe_proxy_var.get().strip() or "auto"

        def worker() -> None:
            try:
                socks5 = detect_probe_socks5_proxy(probe_proxy_str)
                mode_desc = f"socks5://{socks5[0]}:{socks5[1]}" if socks5 else "直连"
                self._log(f"开始测活 Usque 已导入的 {len(targets)} 个 OpenVPN 配置 ({mode_desc})...")
                done = 0
                alive = 0
                with ThreadPoolExecutor(max_workers=min(20, len(targets))) as pool:
                    futs = {pool.submit(probe_endpoint, p.host, p.port, p.protocol, socks5, 3.2): p for p in targets}
                    for fut in as_completed(futs):
                        p = futs[fut]
                        res = fut.result()
                        done += 1
                        if res.ok:
                            alive += 1
                            self.usque_probe_status[p.id] = (True, f"✓ {res.detail}")
                        else:
                            self.usque_probe_status[p.id] = (False, f"✗ {res.detail}")
                        self._set_status(f"测活已导入配置 {done}/{len(targets)}...", done * 100.0 / len(targets))
                self._log(f"已导入配置测活完成: {alive}/{len(targets)} 个可用。")
                self._set_status(f"已导入配置测活完成: {alive}/{len(targets)} 个可用。", 100)
                self.after(0, self._refresh_usque_tab)
            finally:
                self._set_busy(False)

        threading.Thread(target=worker, daemon=True).start()

    def _select_dead_usque_profiles(self) -> None:
        dead_iids = [
            p.id
            for p in self.usque_profiles
            if not p.is_active and self.usque_probe_status.get(p.id, (None, ""))[0] is False
        ]
        self.usque_tree.selection_set(dead_iids)
        self._set_status(f"已选中 {len(dead_iids)} 个失效配置（自动排除当前选中项）。")

    def _on_delete_usque_profiles(self) -> None:
        sel = list(self.usque_tree.selection())
        if not sel:
            messagebox.showinfo("提示", "请先在列表中选择要删除的配置。")
            return
        if not messagebox.askyesno("确认删除", f"确定要从 Usque 删除选中的 {len(sel)} 个链式配置吗？"):
            return
        removed = skipped = 0
        for iid in sel:
            try:
                if self.store.remove_profile(iid):
                    removed += 1
                    self.usque_probe_status.pop(iid, None)
            except UsqueStoreError as exc:
                skipped += 1
                self._log(f"[跳过删除] {exc}")
        self._refresh_usque_tab()
        self._set_status(f"删除完成: 已删除 {removed} 个，跳过 {skipped} 个。")


def launch_gui() -> None:
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            try:
                import ctypes
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
    app = VpnGateUsqueApp()
    app.mainloop()
