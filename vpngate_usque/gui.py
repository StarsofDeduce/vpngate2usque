"""VPNGate discovery and native Usque / Android batch workflows."""
from __future__ import annotations

import ctypes
import json
import math
import os
import queue
import re
import sys
import tempfile
import threading
from dataclasses import replace as clone_node
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .probe import detect_probe_socks5_proxy, probe_nodes_batch
from .usque_clients import (
    AndroidBatchExporter, create_store_for_client, default_client_paths,
    detect_default_client, get_client_info, list_adb_devices,
    list_supported_clients, push_bundle_via_adb,
)
from .vpngate import (
    DEFAULT_BASE_URL, FILTER_PRESETS, FilterOptions, VpnGateNode,
    detect_http_proxy, download_node_ovpn, expand_and_filter_nodes,
    fetch_vpngate_nodes, safe_filename, summarize_ovpn,
)

THEMES = {
    'dark': dict(
        bg='#0D1218', card='#151D26', edge='#243242', field='#1B2531',
        hover='#233142', text='#EBF3F9', dim='#889BB0', disabled='#5B6E82',
        accent='#06B6D4', accent_hover='#22D3EE', primary_fg='#06131A', tint='#103240',
        tint_hover='#154354', tint_fg='#22D3EE', selection='#1C3546', alternate='#18222D',
        heading='#1A2430', heading_fg='#A8BDD1', trough='#101720', thumb='#2C3D4F',
        thumb_hover='#3F566D', ok='#2DD4BF', info='#38BDF8', warn='#60A5FA',
        danger='#FB7185', danger_bg='#351D26', danger_hover='#4B2533',
    ),
    'light': dict(
        bg='#F2F6F8', card='#FFFFFF', edge='#D3DFE8', field='#E7EFF4',
        hover='#D9E6EF', text='#0F172A', dim='#516478', disabled='#94A3B8',
        accent='#0891B2', accent_hover='#0E7490', primary_fg='#FFFFFF', tint='#DCF2F7',
        tint_hover='#C7E9F2', tint_fg='#0E7490', selection='#D3ECF4', alternate='#F6FAFC',
        heading='#E6EEF4', heading_fg='#33475B', trough='#E6EEF4', thumb='#B8C9D7',
        thumb_hover='#93ABC0', ok='#0D9488', info='#0284C7', warn='#0369A1',
        danger='#DC2626', danger_bg='#FEE2E2', danger_hover='#FECACA',
    ),
}
CLIENTS = dict(windows='Windows', macos='macOS', linux='Linux', android='Android / TV')
SORTS = dict(uptime='在线时间|Uptime', speed='速度|Speed', ping='延迟|Ping',
             score='评分|Score', rtt='测活|Probe', country='地区|Region',
             endpoint='地址|Endpoint', proto='协议|Protocol', sessions='会话|Sessions',
             name='配置名称|Profile name', checked='勾选|Checked')
TEMPLATE = '{country} {ip}'
REMOTE = '/sdcard/Download/Usque_VPNGate'


def default_ui_config_path() -> Path:
    if sys.platform == 'win32':
        base = Path(os.environ.get('APPDATA') or Path.home() / 'AppData' / 'Roaming')
    elif sys.platform == 'darwin':
        base = Path.home() / 'Library' / 'Application Support'
    else:
        base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return base / 'vpngate2usque' / 'ui.json'


def detect_system_theme() -> str:
    if sys.platform == 'win32':
        try:
            import winreg
            key = r'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
                value, _ = winreg.QueryValueEx(handle, 'AppsUseLightTheme')
                return 'light' if value == 1 else 'dark'
        except (ImportError, OSError):
            pass
    return 'dark'


def _ui_config_is_link(path: Path) -> bool:
    return path.is_symlink() or path.parent.is_symlink()


def load_saved_theme(config_path: Path | None = None) -> str | None:
    try:
        path = config_path if config_path is not None else default_ui_config_path()
        if not _ui_config_is_link(path):
            with path.open('rb') as stream:
                data = stream.read(4097)
            if len(data) <= 4096:
                config = json.loads(data.decode('utf-8'))
                if isinstance(config, dict) and config.get('theme') in ('dark', 'light'):
                    return config['theme']
    except (OSError, ValueError, RuntimeError):
        pass
    return None


def save_theme_preference(theme_name: str, config_path: Path | None = None) -> None:
    if theme_name not in ('dark', 'light'):
        return
    temp = None
    try:
        path = config_path if config_path is not None else default_ui_config_path()
        if _ui_config_is_link(path):
            return
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile('w', dir=path.parent, encoding='utf-8', delete=False) as stream:
            temp = Path(stream.name)
            json.dump({'theme': theme_name}, stream)
        if not _ui_config_is_link(path):
            os.replace(temp, path)
            temp = None
    except (OSError, ValueError, RuntimeError):
        pass
    finally:
        if temp is not None:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def apply_titlebar_theme(window, is_dark: bool):
    if os.name == 'nt':
        try:
            window.update_idletasks()
            hwnd = ctypes.c_void_p(int(window.wm_frame(), 0))
            get_ancestor = ctypes.windll.user32.GetAncestor
            get_ancestor.restype = ctypes.c_void_p
            hwnd = ctypes.c_void_p(get_ancestor(hwnd, 2) or hwnd.value)
            enabled = ctypes.c_int(1 if is_dark else 0)
            for attr in (20, 19):
                if ctypes.windll.dwmapi.DwmSetWindowAttribute(
                        hwnd, attr, ctypes.byref(enabled), ctypes.sizeof(enabled)) == 0:
                    break
        except (AttributeError, OSError, ValueError, tk.TclError):
            pass


def shield(root):
    image = tk.PhotoImage(master=root, width=32, height=32)
    image.put(root.palette['bg'], to=(0, 0, 32, 32))
    for y in range(2, 30):
        half = min(13, 2 + (y - 2) * 3, round(13 * ((30 - y) / 13) ** .65))
        image.put(root.palette['accent'], to=(16-half, y, 16+half, y+1))
    for x in range(8, 24):
        y = 18 - abs(x - 14)
        image.put(root.palette['bg'], to=(x, y, x+1, y+5))
    return image


class VpnGateUsqueApp(tk.Tk):
    def __init__(self, demo_mode=False, theme: str | None = None, config_path: Path | None = None):
        super().__init__()
        self.demo_mode = demo_mode
        self.title('VPNGate → Usque')
        self.geometry('1240x780')
        self.minsize(1160, 650)
        self.config_path = config_path
        if theme not in ('dark', 'light'):
            theme = 'dark' if demo_mode else load_saved_theme(config_path) or detect_system_theme()
        self.theme_name = theme
        self.palette = THEMES[self.theme_name]
        self._paint(self, bg='bg')
        self._icon_img = shield(self)
        self.iconphoto(True, self._icon_img)
        self.lang = 'zh'
        self.host = 'windows' if demo_mode else detect_default_client()
        self.client = self.host
        self.paths = {'windows': Path(r'C:\Users\User\AppData\Local\Usque')} if demo_mode else {}
        self.page = 0
        self.logs_open = True
        self.history = []
        self.status = '准备就绪|Ready'
        self.all_nodes, self.nodes, self.profiles = [], [], []
        self.checked, self.results, self.health = set(), {}, {}
        self.sort_key, self.reverse = 'uptime', False
        self.bundle, self.devices = None, {}
        self.events = queue.SimpleQueue()
        self.cancel_event = threading.Event()
        self.busy = False
        self._poll_id = self._tip = None
        self._style()
        self.url = tk.StringVar(self, DEFAULT_BASE_URL)
        self.http = tk.StringVar(self, 'http://127.0.0.1:7890' if demo_mode else detect_http_proxy(None) or '')
        self.socks = tk.StringVar(self, 'socks5://127.0.0.1:1080' if demo_mode else 'auto')
        self.country = tk.StringVar(self, '全部')
        self.protocol_var = tk.StringVar(self, 'udp')
        self.limits = [tk.StringVar(self) for _ in range(4)]
        self.exclude, self.replace = tk.BooleanVar(self), tk.BooleanVar(self)
        self.template = tk.StringVar(self, TEMPLATE)
        self.template.trace_add('write', self._preview_name)
        self.output = tk.StringVar(self, r'C:\Users\User\Downloads' if demo_mode else str(Path.home() / 'Downloads'))
        self.zip = tk.BooleanVar(self, True)
        self.device = tk.StringVar(self)
        self.remote = tk.StringVar(self, REMOTE)
        self._build()
        apply_titlebar_theme(self, self.theme_name == 'dark')

    def _style(self):
        self.face = 'Microsoft YaHei UI' if os.name == 'nt' else 'Helvetica' if sys.platform == 'darwin' else 'sans-serif'
        self.font = (self.face, -13)
        self.bold = (self.face, -13, 'bold')
        self.small = (self.face, -12)
        self.mono = ('Consolas' if os.name == 'nt' else 'Courier', -13)
        c = self.palette
        self._list_colors = dict(background=c['field'], foreground=c['text'],
                                 selectBackground=c['selection'], selectForeground=c['text'])
        for key, value in dict(self._list_colors, font=self.font).items():
            self.option_add('*TCombobox*Listbox.' + key, value)
        s = ttk.Style(self)
        if s.theme_use() != 'clam':
            s.theme_use('clam')
        flat = dict(relief='flat', borderwidth=0, lightcolor=c['field'], darkcolor=c['field'],
                    bordercolor=c['field'], focuscolor=c['field'])
        s.configure('TCombobox', **flat, background=c['field'], fieldbackground=c['field'],
                    foreground=c['text'], arrowcolor=c['dim'], padding=4, insertcolor=c['text'],
                    selectbackground=c['selection'], selectforeground=c['text'])
        s.map('TCombobox', fieldbackground=[('readonly', c['field'])],
              foreground=[('disabled', c['disabled']), ('readonly', c['text'])],
              selectbackground=[('readonly', c['field'])], selectforeground=[('readonly', c['text'])],
              background=[('active', c['hover'])], bordercolor=[('focus', c['accent'])],
              lightcolor=[('focus', c['field'])], darkcolor=[('focus', c['field'])])
        s.configure('ComboboxPopdownFrame', background=c['edge'], bordercolor=c['edge'])
        for axis in ('Vertical', 'Horizontal'):
            key = axis + '.TScrollbar'
            s.configure(key, troughcolor=c['trough'], background=c['thumb'], arrowcolor=c['text'],
                        bordercolor=c['trough'], lightcolor=c['thumb'], darkcolor=c['thumb'],
                        gripcount=0, arrowsize=12, relief='flat', borderwidth=0)
            s.map(key, background=[('pressed', c['dim']), ('active', c['thumb_hover'])])
        s.layout('Treeview', [('Treeview.treearea', {'sticky': 'nswe'})])
        s.configure('Treeview', **flat, background=c['card'], fieldbackground=c['card'],
                    foreground=c['text'], rowheight=30, font=self.font)
        s.map('Treeview', background=[('selected', c['selection'])], foreground=[('selected', c['text'])])
        s.configure('Treeview.Heading', **flat, background=c['heading'], foreground=c['heading_fg'],
                    padding=(3, 6), font=self.small)
        s.map('Treeview.Heading', background=[('active', c['hover'])], relief=[('pressed', 'flat')])

    def _paint(self, widget, **tokens):
        # Remember roles, since two roles can share a color in just one theme.
        widget._theme_tokens = {**getattr(widget, '_theme_tokens', {}), **tokens}
        widget.configure(**{key: self.palette[role] for key, role in widget._theme_tokens.items()})
        return widget

    def _repaint(self, widget):
        if hasattr(widget, '_theme_tokens'):
            self._paint(widget)
        if isinstance(widget, ttk.Treeview):
            self._table_colors(widget)
        elif isinstance(widget, ttk.Combobox):
            # Tk creates this Tcl-only listbox lazily and caches it between posts.
            box = f'{widget}.popdown.f.l'
            if self.tk.call('winfo', 'exists', box):
                for key, value in self._list_colors.items():
                    self.tk.call(box, 'configure', '-' + key.lower(), value)
        for child in widget.winfo_children():
            self._repaint(child)
        if isinstance(widget, tk.Toplevel) and widget is not self._tip:
            apply_titlebar_theme(widget, self.theme_name == 'dark')

    def set_theme(self, theme_name: str, persist: bool = True):
        if theme_name not in ('dark', 'light'):
            return
        self.theme_name = theme_name
        self.palette = THEMES[theme_name]
        self._style()
        self._icon_img = shield(self)
        self.iconphoto(True, self._icon_img)
        self.icon_label.configure(image=self._icon_img)
        self.theme_button.configure(text=self._theme_caption())
        self._repaint(self)
        apply_titlebar_theme(self, theme_name == 'dark')
        if persist and not self.demo_mode:
            save_theme_preference(theme_name, self.config_path)

    def _theme_caption(self):
        return self.tr('浅色|Light' if self.theme_name == 'dark' else '暗色|Dark')

    def toggle_theme(self):
        self.set_theme('light' if self.theme_name == 'dark' else 'dark')

    def tr(self, pair):
        return pair.split('|', 1)[-1 if self.lang == 'en' else 0]

    def _frame(self, parent, bg=None, **kw):
        frame = tk.Frame(parent, bd=0, **kw)
        return self._paint(frame, bg=bg or parent._theme_tokens['bg'])

    def _card(self, parent, pad=10, **pack):
        f = self._frame(parent, 'card', highlightthickness=1, padx=pad, pady=pad)
        self._paint(f, highlightbackground='edge')
        f.pack(**(pack or dict(fill='x', pady=(0, 9))))
        return f

    def _label(self, parent, title, color='text', font=None, bg=None, **kw):
        label = tk.Label(parent, text=self.tr(title), font=font or self.font, bd=0, padx=0, pady=0, **kw)
        return self._paint(label, fg=color, bg=bg or parent._theme_tokens['bg'])

    def _button(self, parent, title, command, mode='', pad=12, lock=True):
        bg, fg, hover = {
            'primary': ('accent', 'primary_fg', 'accent_hover'),
            'danger': ('danger_bg', 'danger', 'danger_hover'),
            'active': ('tint', 'tint_fg', 'tint_hover'),
            'quiet': (parent._theme_tokens['bg'], 'dim', 'hover'),
            'tab': ('bg', 'tint_fg', 'hover'),
        }.get(mode, ('field', 'text', 'hover'))
        b = tk.Button(parent, text=self.tr(title), command=command, relief='flat', bd=0,
                      highlightthickness=0, font=self.bold if mode in ('primary', 'tab') else self.font,
                      padx=pad, pady=2, cursor='hand2')
        self._paint(b, bg=bg, fg=fg, activebackground=hover, activeforeground=fg,
                    disabledforeground='primary_fg' if mode == 'primary' else 'disabled')
        b.bind('<Enter>', lambda e: self._paint(b, bg=hover) if b['state'] == 'normal' else None)
        b.bind('<Leave>', lambda e: self._paint(b, bg=bg))
        if lock:
            self.locked.append(b)
        return b

    def _check(self, parent, title, variable, command=None):
        def draw():
            b.configure(text=('☑  ' if variable.get() else '☐  ') + self.tr(title))
            self._paint(b, fg='tint_fg' if variable.get() else 'text', activeforeground='tint_fg')

        def change():
            variable.set(not variable.get())
            draw()
            if command:
                command()
        b = self._button(parent, '', change, 'quiet', 5)
        draw()
        return b

    def _entry(self, parent, var, options=None, editable=False):
        if options is not None:
            return ttk.Combobox(parent, textvariable=var, values=options, width=4, font=self.font,
                                state='normal' if editable else 'readonly', exportselection=False)
        entry = tk.Entry(parent, textvariable=var, font=self.font, width=5, relief='flat', bd=0,
                         highlightthickness=1)
        return self._paint(entry, bg='field', fg='text', insertbackground='text', highlightbackground='field',
                           highlightcolor='accent', selectbackground='selection', selectforeground='text',
                           disabledbackground='field', disabledforeground='disabled')

    def _hide_tip(self, *_):
        if self._tip:
            self._tip.destroy()
            self._tip = None

    def _tooltip(self, widget, text):
        def show(event):
            self._hide_tip()
            tip = self._tip = self._paint(tk.Toplevel(self), bg='hover')
            tip.overrideredirect(True)
            self._label(tip, text).pack(padx=9, pady=6)
            tip.update_idletasks()
            x = min(event.x_root, self.winfo_screenwidth() - tip.winfo_reqwidth() - 12)
            tip.geometry(f'+{max(0, x)}+{event.y_root+22}')
        widget.bind('<Enter>', show, '+')
        widget.bind('<Leave>', self._hide_tip, '+')
        widget.bind('<ButtonPress>', self._hide_tip, '+')

    def _build(self):
        self._hide_tip()
        for child in self.winfo_children():
            child.destroy()
        self.locked = []
        header = self._frame(self, padx=18, pady=6)
        header.pack(fill='x')
        self.icon_label = self._label(header, '', image=self._icon_img)
        self.icon_label.pack(side='left')
        self._label(header, 'VPNGate → Usque', font=(self.face, -21, 'bold')).pack(side='left', padx=(8, 12))
        self._label(header, 'Multi-Client · Zero-Dep', 'dim', self.small, bg='field').pack(side='left', ipady=4, ipadx=8)
        self._button(header, '中文 / EN|EN / 中文', self.toggle_language, lock=False).pack(side='right', padx=(6, 0))
        self.theme_button = self._button(header, self._theme_caption(), self.toggle_theme, 'active', lock=False)
        self.theme_button.pack(side='right', padx=(12, 0))
        group = self._frame(header, 'field')
        group.pack(side='right')
        for info in list_supported_clients():
            b = self._button(group, CLIENTS[info.id], lambda c=info.id: self.switch_client(c),
                             'active' if info.id == self.client else 'quiet')
            b.pack(side='left')
            self._tooltip(b, info.summary_zh + '|' + info.summary_en)
        self._label(header, f'●  本机 {CLIENTS[self.host]}|●  Host {CLIENTS[self.host]}', 'ok', self.small).pack(side='right', padx=14)
        bar = self._frame(self, padx=18)
        bar.pack(fill='x')
        self.nav = []
        for i, title in enumerate(('节点筛选与导入|Discovery & Import', '已导入配置管理|Profile Manager',
                                   'Android 批量同步|Android Sync')):
            box = self._frame(bar)
            box.pack(side='left', padx=(0, 8))
            btn = self._button(box, title, lambda n=i: self.show_tab(n), 'tab', 15, lock=False)
            btn.pack()
            line = self._frame(box, height=3)
            line.pack(fill='x')
            self.nav.append((btn, line))
        if get_client_info(self.client).supports_adb:
            self._label(bar, '●  批量导出  /  ADB|●  Batch export  /  ADB', 'info').pack(side='right')
        else:
            path = str(self._root_dir() / 'chain-profiles')
            button = self._button(bar, '', self.browse, 'quiet', 6)
            button.configure(text=path if len(path) <= 58 else '…' + path[-55:], font=self.small)
            button.pack(side='right')
            self._tooltip(button, f'更改数据目录  ·  {path}|Change data folder  ·  {path}')
            self._label(bar, '●  本地直写|●  Native store' if self._can_store else '●  仅导出|●  Export only', 'info', self.small).pack(side='right')
        self._frame(self, 'edge', height=1).pack(fill='x')
        self._bottom()
        self.tabs = [self._frame(self, padx=18, pady=9) for _ in self.nav]
        self._discovery(self.tabs[0])
        self._manager(self.tabs[1])
        self._android(self.tabs[2])
        self._render()
        self._render_profiles()
        self.show_tab(self.page, refresh=False)
        self._lock(self.busy)

    def toggle_language(self):
        selected, focused = self.tree.selection(), self.tree.focus()
        profile_ids = self.profile_tree.selection()
        scroll = self.tree.yview()
        self.lang = 'en' if self.lang == 'zh' else 'zh'
        if self.country.get() in ('全部', 'All'):
            self.country.set(self.tr('全部|All'))
        self._build()
        self.tree.selection_set(selected)
        if focused:
            self.tree.focus(focused)
        if scroll:
            self.tree.yview_moveto(scroll[0])
        self.profile_tree.selection_set(profile_ids)

    def show_tab(self, index, refresh=True):
        self._hide_tip()
        self.page = index
        for i, tab in enumerate(self.tabs):
            if i == index:
                tab.pack(fill='both', expand=True)
            else:
                tab.pack_forget()
            b, line = self.nav[i]
            self._paint(b, fg='tint_fg' if i == index else 'dim', activeforeground='text')
            self._paint(line, bg='accent' if i == index else 'bg')
        if index == 1 and refresh and not self.busy and self._can_store and not self.demo_mode:
            self.refresh_profiles()

    @property
    def _can_store(self):
        return self.client == self.host and get_client_info(self.client).supports_direct_store

    def _root_dir(self):
        if self.client in self.paths:
            return self.paths[self.client]
        if self.demo_mode:
            return Path(get_client_info(self.client).default_data_dir_hint)
        return default_client_paths(self.client)[0]

    def switch_client(self, client):
        get_client_info(client)
        if self.busy or client == self.client:
            return
        self.client = client
        self.profiles, self.health = [], {}
        self._build()
        self.show_tab(self.page)

    def browse(self):
        if self.demo_mode or self.busy:
            return
        root = self._root_dir()
        choice = filedialog.askdirectory(parent=self, initialdir=str(root) if root.is_dir() else None,
                                         title=self.tr('选择 Usque 数据目录|Choose Usque data folder'))
        if choice:
            path = Path(choice)
            self.paths[self.client] = path.parent if path.name.lower() == 'chain-profiles' else path
            self.profiles, self.health = [], {}
            self._build()
            self.show_tab(self.page)

    def _store(self):
        return create_store_for_client(self.client, data_dir=self.paths.get(self.client))

    def _meter(self, parent, width):
        track = self._frame(parent, 'edge', width=width, height=4)
        fill = self._frame(track, 'accent')
        fill.place(x=0, rely=0, relheight=1, relwidth=0)
        return track, fill

    def _bottom(self):
        foot = self._frame(self, 'card', padx=18, pady=1)
        foot.pack(side='bottom', fill='x')
        self._frame(self, 'edge', height=1).pack(side='bottom', fill='x')
        self.status_label = self._label(foot, '', 'tint_fg', self.small)
        self.status_label.pack(side='left')
        self.log_toggle = self._button(foot, '', self.toggle_logs, 'quiet', 6, lock=False)
        self.log_toggle.pack(side='right')
        self.clear_logs = self._button(foot, '清空|Clear', self._clear_log, 'quiet', 6, lock=False)
        self.clear_logs.pack(side='right', padx=(10, 0))
        self.cancel_bottom = self._button(foot, '取消|Cancel', self.cancel, 'quiet', 6, lock=False)
        self.cancel_bottom.pack(side='right')
        self.progress, self.progress_fill = self._meter(foot, 126)
        self.progress.pack(side='right', padx=(10, 8))
        self.drawer = self._frame(self, 'trough', padx=18, pady=4)
        self.log = tk.Text(self.drawer, height=4, width=1, relief='flat', bd=0, highlightthickness=0,
                           font=self.mono, wrap='word', padx=3)
        self._paint(self.log, bg='trough', fg='heading_fg', selectbackground='selection',
                    selectforeground='text', inactiveselectbackground='selection', insertbackground='text')
        scroll = ttk.Scrollbar(self.drawer, command=self.log.yview)
        scroll.pack(side='right', fill='y')
        self.log.configure(yscrollcommand=scroll.set)
        self.log.pack(fill='both', expand=True)
        self._draw_logs()
        self._draw_status()

    def toggle_logs(self):
        self.logs_open = not self.logs_open
        self._draw_logs()

    def _draw_logs(self):
        self.log_toggle.configure(text=self.tr('▴  收起|▴  Hide' if self.logs_open else '▾  日志|▾  Logs'))
        if self.logs_open:
            self.drawer.pack(side='bottom', fill='x')
        else:
            self.drawer.pack_forget()
        self.log.configure(state='normal')
        self.log.delete('1.0', 'end')
        self.log.insert('end', '\n'.join(f'{stamp}   {self.tr(msg)}' for stamp, msg in self.history))
        self.log.see('end')
        self.log.configure(state='disabled')

    def _clear_log(self):
        self.history.clear()
        self._draw_logs()

    def log_message(self, msg, stamp=None):
        self.history.append((stamp or datetime.now().strftime('%H:%M:%S'), msg))
        self.history = self.history[-150:]
        self._draw_logs()

    def _draw_status(self):
        self.status_label.configure(text='●  ' + self.tr(self.status))
        self.progress_fill.place_configure(relwidth=getattr(self, 'percent', 0) / 100)

    def _status(self, text, percent=0):
        self.status, self.percent = text, percent
        self._draw_status()

    def _section(self, parent, name):
        row = self._frame(parent)
        row.pack(fill='x', pady=(0, 2))
        self._label(row, name, 'text', self.bold).pack(side='left')
        return row

    def _field(self, parent, name, variable, col, row=0, values=None, editable=False, weight=1):
        f = self._frame(parent)
        f.grid(row=row, column=col, sticky='ew', padx=(0, 8), pady=1)
        parent.columnconfigure(col, weight=weight)
        self._label(f, name, 'dim', self.small).pack(anchor='w', pady=(0, 2))
        w = self._entry(f, variable, values, editable)
        w.pack(fill='x', ipady=2 if values is None else 0)
        return w

    def _discovery(self, tab):
        source = self._card(tab, 5)
        title = self._section(source, '节点来源与筛选预设|Source & presets')
        self._label(title, 'VPNGate', 'info', self.small, bg='field').pack(side='right', ipadx=7, ipady=2)
        row = self._frame(source)
        row.pack(fill='x')
        self._field(row, 'VPNGate URL', self.url, 0, weight=5)
        self._field(row, 'HTTP 代理|HTTP proxy', self.http, 1, weight=3)
        self._field(row, '测活 SOCKS5 代理|Probe SOCKS5 proxy', self.socks, 2, weight=3)
        self._button(row, '获取列表|Fetch list', self.fetch, 'primary', 15).grid(row=0, column=3, sticky='s', pady=2, padx=(0, 8))
        self.cancel_inline = self._button(row, '取消|Cancel', self.cancel, lock=False)
        self.cancel_inline.grid(row=0, column=4, sticky='s', pady=2)
        chips = self._frame(source)
        chips.pack(fill='x', pady=(6, 0))
        self._label(chips, '预设|PRESETS', 'dim', self.small).pack(side='left', padx=(0, 10))
        for p in FILTER_PRESETS:
            self._button(chips, p.label_zh + '|' + p.label_en,
                         lambda preset=p: self.apply_preset(preset), 'active' if p.id == getattr(self, 'preset', '') else '', 9).pack(side='left', padx=(0, 6))
        filters = self._card(tab, 5)
        self._section(filters, '筛选与命名|Filters & naming')
        grid = self._frame(filters)
        grid.pack(fill='x')
        country = self._field(grid, '国家 / 地区|Country / region', self.country, 0,
                              values=(self.tr('全部|All'), 'JP', 'US', 'KR', 'TW', 'SG', 'JP,US,KR'), editable=True)
        protocol = self._field(grid, '协议|Protocol', self.protocol_var, 1, values=('udp', 'tcp', 'both'))
        for i, text in enumerate(('在线 ≤ 天|Uptime ≤ days', '在线 ≥ 天|Uptime ≥ days',
                                  '最低 Mbps|Min. Mbps', '最高延迟 ms|Max. ping ms')):
            field = self._field(grid, text, self.limits[i], i+2)
            field.bind('<Return>', lambda e: self._apply_filters())
        choices = {self.tr(SORTS[k]): k for k in SORTS}
        sort = tk.StringVar(self, self.tr(SORTS[self.sort_key]))
        self.sort_label = sort
        sort_widget = self._field(grid, '排序|Sort by', sort, 6, values=tuple(choices), weight=2)
        sort_widget.bind('<<ComboboxSelected>>', lambda e: self._sort(choices[sort.get()], toggle=False))
        for field in (country, protocol):
            field.bind('<<ComboboxSelected>>', lambda e: self._apply_filters())
            field.bind('<Return>', lambda e: self._apply_filters())
        naming = self._frame(filters)
        naming.pack(fill='x', pady=(2, 0))
        self._label(naming, '命名模板|Name template', 'dim', self.small).pack(side='left', padx=(0, 8))
        name = self._entry(naming, self.template)
        name.configure(width=23)
        name.pack(side='left', ipady=2)
        self._tooltip(name, '{country} · {country_short} · {ip} · {port} · {proto} · {days} · {uptime} · {fqdn}')
        self.preview_label = self._label(naming, '', 'dim', self.small)
        self.preview_label.pack(side='left', padx=10)
        self._button(naming, '应用筛选|Apply filters', self._apply_filters, pad=9).pack(side='right')
        self._check(naming, '排除 public-vpn-*|Exclude public-vpn-*', self.exclude, self._apply_filters).pack(side='right')
        actions = self._card(tab, 7, side='bottom', fill='x', pady=(8, 0))
        for text, selection in (('全选|Select all', 'all'), ('清空|Clear', 'none'), ('仅勾选可用|Check reachable', 'alive')):
            self._button(actions, text, lambda s=selection: self.select_nodes(s), pad=8).pack(side='left', padx=(0, 5))
        self.count_labels = []
        for color in ('dim', 'ok', 'info'):
            label = self._label(actions, '', color, self.small, bg='field')
            label.pack(side='left', padx=(0, 4), ipadx=6, ipady=3)
            self.count_labels.append(label)
        label = f'一键导入 Usque ({CLIENTS[self.client]})|Import to Usque ({CLIENTS[self.client]})'
        if self.client == 'android':
            label = '导出 Android 批量包 / ADB 推送|Android bundle / ADB push'
        self._button(actions, label, self.import_nodes, 'primary').pack(side='right')
        self._check(actions, '覆盖已有|Replace', self.replace).pack(side='right', padx=4)
        self._button(actions, '导出 .ovpn|Export .ovpn', self.export_nodes, pad=8).pack(side='right', padx=(5, 0))
        self._button(actions, '批量测活|Probe batch', self.probe_nodes, pad=8).pack(side='right')
        columns = [('checked', '选|✓', 48), ('country', '地区|Region', 101), ('endpoint', 'IP / PORT', 186),
                   ('proto', '协议|Protocol', 75), ('uptime', '在线时间|Uptime', 98), ('speed', '速度|Speed', 106),
                   ('ping', '延迟|Ping', 82), ('rtt', 'OpenVPN 测活|OpenVPN probe', 131), ('name', '配置名称|Profile name', 250)]
        self.tree = self._table(tab, columns, selectable=True)
        self.node_columns = columns
        self.tree.bind('<Button-1>', self._check_click)
        self.tree.bind('<Double-1>', self._check_double)
        self.tree.bind('<space>', self._check_space)
        self.tree.bind('<Button-3>', self._context)
        self.tree.bind('<Shift-F10>', self._keyboard_context)
        if sys.platform == 'darwin':
            self.tree.bind('<Control-Button-1>', self._context)

    def _table(self, parent, columns, selectable=False):
        shell = self._card(parent, 0, fill='both', expand=True)
        ids = [key for key, _, _ in columns]
        tree = ttk.Treeview(shell, columns=ids, show='headings', height=3,
                            selectmode='browse' if selectable else 'extended')
        sy = ttk.Scrollbar(shell, command=tree.yview)
        sx = ttk.Scrollbar(shell, orient='horizontal', command=tree.xview)
        tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        tree.grid(row=0, column=0, sticky='nsew')
        sy.grid(row=0, column=1, sticky='ns')
        sx.grid(row=1, column=0, columnspan=2, sticky='ew')
        shell.rowconfigure(0, weight=1)
        shell.columnconfigure(0, weight=1)
        for key, label, width in columns:
            anchor = 'w' if key in ('name', 'endpoint', 'id', 'country') else 'center'
            tree.heading(key, text=self.tr(label), anchor=anchor)
            tree.column(key, width=width, minwidth=min(width, 45), anchor=anchor, stretch=key != 'checked')
        self._table_colors(tree)
        return tree

    def _table_colors(self, tree):
        states = dict(neutral='dim', good='ok', bad='danger', active='info', text='text')
        for parity, bg in enumerate(('card', 'alternate')):
            for state, color in states.items():
                tree.tag_configure(f'{parity}-{state}', background=self.palette[bg], foreground=self.palette[color])

    @staticmethod
    def _key(node):
        return f'{node.ip}:{node.port}/{node.protocol}'

    def set_nodes(self, nodes):
        self.all_nodes = list(nodes)
        self.checked.clear()
        self.results = {self._key(n): (n.probe_ok, n.probe_rtt_ms)
                        for n in self.all_nodes if n.probe_ok is not None}
        return self._apply_filters()

    def apply_preset(self, preset):
        if isinstance(preset, str):
            preset = next(p for p in FILTER_PRESETS if p.id == preset)
        self.preset = preset.id
        self.country.set(self.tr('全部|All') if preset.countries == '全部' else preset.countries)
        self.protocol_var.set(preset.protocol)
        for var, value in zip(self.limits, (preset.max_days, None, preset.min_speed_mbps, preset.max_ping_ms)):
            var.set('' if value is None else f'{value:g}')
        self.exclude.set(preset.exclude_public_academic)
        self.sort_key, self.reverse = preset.sort_by, preset.sort_by in ('speed', 'score')
        self._apply_filters()
        self._build()

    def _apply_filters(self):
        if self.busy:
            return
        try:
            limits = [cast(v.get()) if v.get().strip() else None
                      for v, cast in zip(self.limits, (float, float, float, int))]
            if any(v is not None and (not math.isfinite(v) or v < 0) for v in limits):
                raise ValueError
        except ValueError:
            self._status('筛选条件需为非负数字，延迟需为整数|Use nonnegative filter values and a whole number for ping')
            return
        country = re.split(r'[,，;；]', self.country.get())
        expanded = expand_and_filter_nodes(self.all_nodes, FilterOptions(
            countries=country, protocol=self.protocol_var.get(), max_days=limits[0], min_days=limits[1],
            min_speed_mbps=limits[2], max_ping_ms=limits[3], exclude_public_academic=self.exclude.get()))
        by_endpoint = {}
        for node in expanded:
            by_endpoint.setdefault(self._key(node), node)
        self.nodes = list(by_endpoint.values())
        for n in self.nodes:
            n.probe_ok, n.probe_rtt_ms = self.results.get(self._key(n), (n.probe_ok, n.probe_rtt_ms))
        self._sort(self.sort_key, toggle=None)
        return True

    def _sort(self, key, toggle=True):
        if toggle and key == self.sort_key:
            self.reverse = not self.reverse
        elif toggle is not None:
            self.reverse = key in ('speed', 'score')
        self.sort_key = key
        self.sort_label.set(self.tr(SORTS[key]))
        value = dict(uptime=lambda n: n.uptime_days, speed=lambda n: n.speed_mbps, ping=lambda n: n.ping_ms,
                     score=lambda n: n.score, country=lambda n: n.country_short, endpoint=lambda n: (n.ip, n.port),
                     proto=lambda n: n.protocol, sessions=lambda n: n.sessions, name=self._name,
                     checked=lambda n: self._key(n) in self.checked,
                     rtt=lambda n: ((0, n.probe_rtt_ms or 0) if n.probe_ok else (1, 0)) if n.probe_ok is not None else None)[key]
        present, missing = [], []
        for n in self.nodes:
            (missing if value(n) is None else present).append(n)
        self.nodes[:] = sorted(present, key=value, reverse=self.reverse) + missing
        self._render()

    def _name(self, node):
        try:
            return node.format_name(self.template.get() or TEMPLATE) or node.format_name(TEMPLATE)
        except (KeyError, ValueError, IndexError, AttributeError):
            return node.format_name(TEMPLATE)

    def _preview_name(self, *_):
        if not hasattr(self, 'preview_label'):
            return
        sample = self.nodes[0] if self.nodes else VpnGateNode('Japan', 'JP', '203.0.113.42', '', udp_port=1194)
        try:
            preview = sample.format_name(self.template.get() or TEMPLATE)
            text = self.tr('预览|Preview') + '  ·  ' + (preview or self._name(sample))
        except (KeyError, ValueError, IndexError, AttributeError):
            text = self.tr('模板无效，将使用默认名称|Invalid template. The default name will be used.')
        self.preview_label.configure(text=text)
        for iid, n in self.node_rows.items():
            self.tree.set(iid, 'name', self._name(n))

    @staticmethod
    def _endpoint(host, port):
        return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'

    def _probe_badge(self, ok, ms):
        if ok:
            return (f'✓  {ms:.0f} ms' if ms is not None else self.tr('✓  可用|✓  Reachable')), 'good'
        if ok is False:
            return self.tr('✗  超时 / 失败|✗  Timeout / Failed'), 'bad'
        return self.tr('—  未测|—  Untested'), 'neutral'

    def _render(self):
        selected = self.tree.selection()
        scroll = self.tree.yview()
        self.tree.delete(*self.tree.get_children())
        self.node_rows = {}
        for col, label, _ in self.node_columns:
            self.tree.heading(col, text=self.tr(label) + (('  ▼' if self.reverse else '  ▲') if col == self.sort_key else ''),
                              command=lambda k=col: self._sort(k))
        for idx, n in enumerate(self.nodes):
            key = self._key(n)
            badge, state = self._probe_badge(n.probe_ok, n.probe_rtt_ms)
            iid = self.tree.insert('', 'end', iid=key, tags=(f'{idx%2}-{state}',), values=(
                '☑' if key in self.checked else '☐', n.country_short, self._endpoint(n.ip, n.port),
                n.protocol.upper(), f'{n.uptime_days:g} d' if n.uptime_days is not None else '—',
                f'{n.speed_mbps:g} Mbps' if n.speed_mbps is not None else '—',
                f'{n.ping_ms} ms' if n.ping_ms is not None else '—', badge, self._name(n)))
            self.node_rows[iid] = n
        remaining = [i for i in selected if i in self.node_rows]
        if remaining:
            self.tree.selection_set(remaining)
            self.tree.focus(remaining[0])
        if scroll:
            self.tree.yview_moveto(scroll[0])
        self._preview_name()
        self._counts()

    def _counts(self):
        counts = (len(self.nodes), sum(n.probe_ok is True for n in self.nodes), len(self._targets()))
        for label, title, number in zip(self.count_labels, ('节点|Nodes', '可用|Alive', '已选|Checked'), counts):
            label.configure(text=f'{self.tr(title)}  {number}')
        self.android_counts.configure(text=self.tr(f'已选 {counts[2]}  ·  可用 {counts[1]}|{counts[2]} checked  ·  {counts[1]} reachable'))

    def _targets(self):
        return [n for n in self.nodes if self._key(n) in self.checked]

    def select_nodes(self, mode):
        for key, n in self.node_rows.items():
            if mode == 'all' or (mode == 'alive' and n.probe_ok):
                self.checked.add(key)
            else:
                self.checked.discard(key)
            self.tree.set(key, 'checked', '☑' if key in self.checked else '☐')
        self._counts()

    def toggle_node(self, iid):
        if iid in self.node_rows:
            self.checked.symmetric_difference_update({iid})
            self.tree.set(iid, 'checked', '☑' if iid in self.checked else '☐')
            self._counts()

    def _check_click(self, event):
        if self.tree.identify_column(event.x) == '#1' and self.tree.identify_region(event.x, event.y) == 'cell':
            iid = self.tree.identify_row(event.y)
            self.tree.focus_set()
            self.tree.focus(iid)
            self.tree.selection_set(iid)
            self.toggle_node(iid)
            return 'break'

    def _check_double(self, event):
        if self.tree.identify_column(event.x) != '#1':
            self.toggle_node(self.tree.identify_row(event.y))
        return 'break'

    def _check_space(self, _):
        self.toggle_node(self.tree.focus())
        return 'break'

    def _keyboard_context(self, _event):
        iid = self.tree.focus()
        box = self.tree.bbox(iid) if iid else None
        if box:
            self._post_context(iid, self.tree.winfo_rootx() + box[0] + 18,
                               self.tree.winfo_rooty() + box[1] + box[3])
        return 'break'

    def _context(self, event):
        return self._post_context(self.tree.identify_row(event.y), event.x_root, event.y_root)

    def _post_context(self, iid, x, y):
        if iid not in self.node_rows:
            return
        n = self.node_rows[iid]
        self.tree.selection_set(iid)
        self.tree.focus(iid)
        old_menu = getattr(self, 'row_menu', None)
        if old_menu and old_menu.winfo_exists():
            old_menu.destroy()
        menu = self.row_menu = tk.Menu(self.tree, tearoff=False, borderwidth=0, relief='flat', font=self.font)
        self._paint(menu, bg='field', fg='text', activebackground='hover', activeforeground='text')
        for title, callback in [('复制 IP:端口|Copy IP:Port', lambda: self._copy(n)),
                                ('单节点测活|Probe this node', lambda: self.probe_nodes([n])),
                                ('预览 .ovpn 配置摘要|Preview .ovpn', lambda: self.preview_ovpn(n)),
                                ('导出此节点 .ovpn|Export single .ovpn', lambda: self.export_nodes([n]))]:
            menu.add_command(label=self.tr(title), command=callback)
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()
        return 'break'

    def _copy(self, node):
        self.clipboard_clear()
        self.clipboard_append(self._endpoint(node.ip, node.port))
        self._status('已复制节点地址|Endpoint copied')

    def _manager(self, tab):
        card = self._card(tab, 14)
        self._section(card, 'Usque 本地配置|Usque native profiles')
        strip = self._frame(card)
        strip.pack(fill='x', pady=5)
        quota = self._frame(strip, 'field', padx=12, pady=8)
        quota.pack(side='left', padx=(0, 14))
        self._label(quota, '配置配额|PROFILE QUOTA', 'dim', self.small).pack(anchor='w')
        self.quota_label = self._label(quota, '', 'tint_fg', (self.face, -21, 'bold'))
        self.quota_label.pack(anchor='w')
        track, self.quota_fill = self._meter(quota, 122)
        track.pack(pady=(6, 1))
        details = self._frame(strip)
        details.pack(side='left', fill='x', expand=True, padx=2)
        self.active_label = self._label(details, '', 'info', self.bold)
        self.active_label.pack(anchor='w', pady=(0, 7))
        self._label(details, self.tr('目标客户端|Target client') + '  ·  ' + CLIENTS[self.client], 'text').pack(anchor='w')
        if self.client != 'android':
            path = str(self._root_dir() / 'chain-profiles')
            path_label = self._label(details, '', 'dim', self.small)
            path_label.configure(text=path if len(path) <= 100 else '…' + path[-97:])
            path_label.pack(anchor='w', pady=(4, 0))
            self._tooltip(path_label, path)
            self._button(strip, '更改目录|Browse folder', self.browse).pack(side='right')
        if not self._can_store:
            banner = self._card(tab, 10)
            self._label(banner, '●  此目标使用 Android 批量导入。|●  This target uses Android batch import.' if self.client == 'android'
                        else '●  此目标的系统密钥仅可在对应操作系统中使用。|●  This target’s system keys are available on its own OS.', 'warn').pack(side='left')
            self._button(banner, '打开 Android 同步|Open Android Sync', lambda: self.show_tab(2)).pack(side='right')
            self._button(banner, '切换到本机|Switch to host', lambda: self.switch_client(self.host)).pack(side='right', padx=8)
        tools = self._card(tab, 8)
        if self._can_store:
            for text, handler, mode, side in [
                ('刷新列表|Refresh list', self.refresh_profiles, '', 'left'),
                ('测活全部 OpenVPN|Probe all OpenVPN', self.probe_profiles, '', 'left'),
                ('选中失效节点|Select unreachable', self.select_dead, '', 'left'),
                ('删除选中配置|Delete selected profiles', self.delete_profiles, 'danger', 'right'),
            ]:
                self._button(tools, text, handler, mode).pack(side=side, padx=(0, 6))
        else:
            self._label(tools, '此客户端在本机无可管理的配置。|This target has no manageable store on this host.', 'dim').pack(side='left')
        self.profile_tree = self._table(tab, [('name', '配置名称|Profile name', 220), ('endpoint', 'IP / PORT', 170),
                                             ('proto', '协议|Protocol', 80), ('id', '配置 ID|Profile ID', 300),
                                             ('state', '配置状态|Status', 190)])
        self.profile_note = self._label(tab, '', 'dim', self.small)
        self.profile_note.pack(anchor='w', pady=(7, 0))

    def _render_profiles(self):
        active = [p.name for p in self.profiles if p.is_active]
        title = self.tr('●  当前配置|●  Active profile')
        active_names = ', '.join(active) or '—'
        self.active_label.configure(text=f'{title}  ·  {active_names[:72]}')
        self.quota_label.configure(text=f'{len(self.profiles)} / 128' if self._can_store else '— / 128')
        self.quota_fill.place_configure(relwidth=min(len(self.profiles) / 128, 1))
        self.profile_note.configure(text=self.tr('当前配置受保护，无法从此处删除。|Active profiles are protected from deletion.'))
        selected = self.profile_tree.selection()
        self.profile_tree.delete(*self.profile_tree.get_children())
        for i, p in enumerate(self.profiles):
            badge, state = self._probe_badge(*self.health.get(p.id, (None, None)))
            if p.is_active:
                badge, state = self.tr('●  当前选中|●  Active profile'), 'active'
            self.profile_tree.insert('', 'end', iid=p.id, values=(p.name, self._endpoint(p.host, p.port),
                                     p.protocol.upper(), p.id, badge), tags=(f'{i%2}-{state}',))
        self.profile_tree.selection_set([i for i in selected if self.profile_tree.exists(i)])

    def _android(self, tab):
        intro = self._card(tab, 14)
        self._label(intro, 'Android / Android TV', 'text', (self.face, -24, 'bold')).pack(anchor='w')
        self._label(intro, '批量导出已勾选的节点，可通过 USB 调试推送到设备。|Export checked nodes as a bundle and optionally transfer it over USB debugging.', 'dim').pack(anchor='w', pady=(5, 0))
        self.android_counts = self._label(intro, '', 'info', self.small, bg='field')
        self.android_counts.place(relx=1, rely=0, anchor='ne')
        bundle = self._card(tab, 14)
        self._section(bundle, '生成校验批量包|Build a validated bundle')
        row = self._frame(bundle)
        row.pack(fill='x')
        self._field(row, '输出目录|Output folder', self.output, 0)
        self._button(row, '浏览目录|Browse', self._browse_output).grid(row=0, column=1, sticky='s', padx=(0, 8), pady=2)
        self._check(row, '另存 .zip|Also save .zip', self.zip).grid(row=0, column=2, sticky='s', padx=(0, 9), pady=2)
        self._button(row, '生成 Usque 校验批量包|Export batch bundle', self.export_bundle, 'primary').grid(row=0, column=3, sticky='s', pady=2)
        self.bundle_label = self._label(bundle, '', 'dim', self.small)
        self.bundle_label.pack(anchor='w', pady=(7, 0))
        self._draw_bundle()
        adb = self._card(tab, 14)
        self._section(adb, 'ADB 设备|ADB device')
        row = self._frame(adb)
        row.pack(fill='x')
        self.device_box = self._field(row, '目标设备|Target device', self.device, 0, values=tuple(self.devices), weight=2)
        self._button(row, '刷新 ADB 设备|Refresh devices', self.refresh_devices).grid(row=0, column=1, sticky='s', padx=(0, 12), pady=2)
        self._field(row, '设备目录|Remote path', self.remote, 2, weight=3)
        self._button(row, '一键 ADB 推送到设备|Push via ADB', self.push_bundle, 'primary').grid(row=0, column=3, sticky='s', pady=2)
        self._label(adb, '请开启开发者选项及 USB 调试，并在设备上授权此电脑。|Enable Developer Options and USB debugging, then authorize this computer on the device.', 'dim', self.small).pack(anchor='w', pady=(7, 0))
        guide = self._card(tab, 14)
        self._section(guide, '在设备上导入|Import on the device')
        steps = self._frame(guide)
        steps.pack(fill='x', pady=(4, 0))
        for i, (title, note) in enumerate([
            ('打开 Usque|Open Usque', '在 Android 或 Android TV 上启动应用。|Launch the app on Android or Android TV.'),
            ('进入链式代理|Go to Chain Proxy', '打开 OpenVPN，然后选择「批量导入」。|Open OpenVPN and choose Batch Import.'),
            ('选择 .ovpn 文件|Select the .ovpn files', '打开推送目录并导入配置。|Open the transfer folder and import the profiles.'),
        ], 1):
            tile = self._frame(steps, 'field', padx=12, pady=11)
            tile.grid(row=0, column=i, sticky='nsew', padx=(0, 8) if i < 3 else 0)
            steps.columnconfigure(i, weight=1, uniform='steps')
            self._label(tile, f'{i:02d}', 'tint_fg', self.mono).pack(anchor='w')
            self._label(tile, title, 'text', self.bold).pack(anchor='w', pady=(3, 3))
            self._label(tile, note, 'dim', self.small, wraplength=307, justify='left').pack(anchor='w')

    def _draw_bundle(self):
        self.bundle_label.configure(text=self.tr('●  暂未生成批量包|●  No bundle exported yet') if self.bundle is None else
                                    f'{self.tr("●  批量包已就绪|●  Bundle ready")}  ·  {self.bundle}')
        self._paint(self.bundle_label, fg='ok' if self.bundle else 'dim')

    def _lock(self, busy):
        self.busy = busy
        for widget in self.locked:
            widget.configure(state='disabled' if busy else 'normal')
        for widget in (self.cancel_inline, self.cancel_bottom):
            widget.configure(state='normal' if busy and not self.cancel_event.is_set() else 'disabled')

    def _run(self, label, work, complete=None):
        if self.busy or self.demo_mode:
            return
        events = self.events
        token = self.cancel_event = threading.Event()
        self._lock(True)
        self._status(label)

        def emit(kind, *args):
            events.put((kind, args))

        def runner():
            try:
                result = work(token, emit)
            except Exception as exc:
                emit('finish', None, None, str(exc))
            else:
                emit('finish', complete, result, None)

        threading.Thread(target=runner, daemon=True).start()
        self._poll_id = self.after(35, self._poll)

    def _poll(self):
        self._poll_id = None
        while not self.events.empty():
            kind, args = self.events.get_nowait()
            if kind == 'log':
                self.log_message(*args)
            elif kind == 'progress' and not self.cancel_event.is_set():
                self._status(*args)
            elif kind == 'finish':
                callback, value, error = args
                cancelled = self.cancel_event.is_set()
                self._lock(False)
                if error:
                    self.log_message('操作失败 · ' + error + '|Operation failed · ' + error)
                    self._status('操作失败，详见日志|Operation failed. See logs for details.')
                    if not self.logs_open:
                        self.toggle_logs()
                else:
                    self._status('操作完成|Done', 100)
                    if callback:
                        callback(value)
                if cancelled:
                    self._status('已取消，已完成的结果已保留|Cancelled. Completed results were kept.')
        if self.busy and self._poll_id is None:
            self._poll_id = self.after(35, self._poll)

    def cancel(self):
        if self.busy:
            self.cancel_event.set()
            self._lock(True)
            self._status('正在取消…|Cancelling…')

    def destroy(self):
        self.cancel_event.set()
        if self._poll_id is not None:
            self.after_cancel(self._poll_id)
        super().destroy()

    def _source(self):
        proxy = self.http.get().strip()
        return self.url.get().strip() or DEFAULT_BASE_URL, None if proxy.lower() in ('', 'none', 'direct') else proxy

    def fetch(self):
        url, proxy = self._source()

        def work(token, _emit):
            return fetch_vpngate_nodes(base_url=url, proxy=proxy) if not token.is_set() else []

        def done(nodes):
            if not self.cancel_event.is_set():
                message = f'已获取 {len(nodes)} 个节点|Fetched {len(nodes)} nodes'
                if self.set_nodes(nodes):
                    self._status(message, 100)
                self.log_message(message)
        self._run('正在获取 VPNGate 节点…|Fetching VPNGate nodes…', work, done)

    def _need_nodes(self, targets):
        if targets:
            return True
        self._status('请先在发现页勾选节点|Check nodes in Discovery first')
        return False

    def _probe(self, nodes, done):
        socks = self.socks.get().strip() or 'auto'

        def work(token, emit):
            proxy = detect_probe_socks5_proxy(socks)
            def progress(i, total, _node):
                emit('progress', f'正在测活 {i}/{total}|Probing {i}/{total}', i / total * 100)
            return probe_nodes_batch(nodes, socks5_proxy=proxy, on_progress=progress, cancel_event=token)
        self._run('正在准备测活…|Preparing probes…', work, done)

    def probe_nodes(self, targets=None):
        targets = (self._targets() or self.nodes) if targets is None else targets
        if not self._need_nodes(targets):
            return
        copies = [clone_node(n) for n in targets]

        def done(nodes):
            for n in nodes:
                self.results[self._key(n)] = n.probe_ok, n.probe_rtt_ms
            self._apply_filters()
            count = sum(n.probe_ok is True for n in nodes)
            self.log_message(f'测活结果 · {count}/{len(nodes)} 可用|Probe results · {count}/{len(nodes)} reachable')
        self._probe(copies, done)

    def preview_ovpn(self, node):
        url, proxy = self._source()

        def work(_token, _emit):
            return summarize_ovpn(download_node_ovpn(node, base_url=url, proxy=proxy))

        def done(info):
            dialog = self._paint(tk.Toplevel(self), bg='bg')
            dialog.title(self.tr('OpenVPN 配置摘要|OpenVPN configuration summary'))
            dialog.transient(self)
            dialog.resizable(False, False)
            card = self._card(dialog, 16, fill='both', expand=True, padx=12, pady=12)
            self._label(card, 'OpenVPN  /  .ovpn', 'tint_fg', (self.face, -19, 'bold')).pack(anchor='w', pady=(0, 10))
            endpoints = ', '.join(self._endpoint(r['host'], r['port'] or '—') for r in info['remotes'])
            for k, v in [('协议|Protocol', info['protocol']), ('地址|Endpoint', endpoints),
                         ('加密算法|Cipher', info['cipher']), ('认证算法|Auth', info['auth']),
                         ('内嵌区块|Inline blocks', ', '.join(info['inline_blocks'])),
                         ('大小|Size', f"{info['size_bytes']} B  ·  {info['line_count']} {self.tr('行|lines')}")]:
                self._label(card, self.tr(k), 'dim').pack(anchor='w', pady=(5, 1))
                label = self._label(card, '', wraplength=430, justify='left')
                label.configure(text=v or '—')
                label.pack(anchor='w')
            self._button(card, '关闭|Close', dialog.destroy, 'primary', lock=False).pack(anchor='e', pady=(12, 0))
            dialog.bind('<Escape>', lambda e: dialog.destroy())
            apply_titlebar_theme(dialog, self.theme_name == 'dark')
            dialog.wait_visibility()
            dialog.grab_set()
            dialog.focus_set()
        self._run('正在读取 OpenVPN 摘要…|Reading OpenVPN summary…', work,
                  lambda info: None if self.cancel_event.is_set() else done(info))

    def _download_job(self, targets, operation, label, done=None):
        url, proxy = self._source()
        items = [(n, self._name(n)) for n in targets]

        def work(token, emit):
            outcomes = []
            for index, (node, name) in enumerate(items, 1):
                if token.is_set():
                    break
                emit('progress', f'正在处理 {index}/{len(items)}|Processing {index}/{len(items)}', (index - 1) / len(items) * 100)
                try:
                    config = download_node_ovpn(node, base_url=url, proxy=proxy)
                    if token.is_set():
                        break
                    outcomes.append(operation(name, config, index))
                except Exception as exc:
                    text = str(exc)
                    emit('log', f'{name} · 失败 · {text}|{name} · Failed · {text}')
            return outcomes

        def complete(results):
            text = f'已处理 {len(results)}/{len(items)}|Processed {len(results)}/{len(items)}'
            self._status(text, 100)
            self.log_message(text)
            if done:
                done(results)
        self._run(label, work, complete)

    def export_nodes(self, targets=None):
        if self.busy or self.demo_mode:
            return
        targets = self._targets() if targets is None else targets
        if not self._need_nodes(targets):
            return
        if len(targets) == 1:
            choice = filedialog.asksaveasfilename(parent=self, defaultextension='.ovpn',
                initialfile=safe_filename(self._name(targets[0])) + '.ovpn', filetypes=[('OpenVPN', '*.ovpn')])
        else:
            choice = filedialog.askdirectory(parent=self, title=self.tr('选择导出目录|Choose export folder'))
        if not choice:
            return
        folder = Path(choice)

        def write(name, config, _index):
            if len(targets) == 1:
                folder.write_text(config, encoding='utf-8')
            else:
                base = safe_filename(name)
                for i in range(1, len(targets) + 10000):
                    path = folder / ((base if i == 1 else f'{base} ({i})') + '.ovpn')
                    try:
                        with path.open('x', encoding='utf-8') as handle:
                            handle.write(config)
                    except FileExistsError:
                        continue
                    break
                else:
                    raise FileExistsError(base)
            return True
        self._download_job(targets, write, '正在导出 OpenVPN 文件…|Exporting OpenVPN files…')

    def import_nodes(self):
        if self.client == 'android':
            self.show_tab(2)
            return
        if not self._can_store:
            self.show_tab(1)
            self._status('请在目标操作系统上导入，也可导出 .ovpn|Import on the target OS or export .ovpn files')
            return
        targets = self._targets()
        if self.busy or self.demo_mode or not self._need_nodes(targets):
            return
        replace = self.replace.get()
        store = None

        def save(name, config, _index):
            nonlocal store
            if store is None:
                store = self._store()
            return store.import_openvpn(name, config, dedupe=not replace, replace_existing=replace)[1]

        def done(results):
            counts = [results.count(k) for k in ('imported', 'replaced', 'skipped')]
            a, b, c = counts
            self.log_message(f'导入 {a} · 替换 {b} · 跳过 {c}|Imported {a} · Replaced {b} · Skipped {c}')
            if self.page == 1 and not self.cancel_event.is_set():
                self.refresh_profiles()
        self._download_job(targets, save, '正在导入 Usque…|Importing into Usque…', done)

    def refresh_profiles(self):
        if not self._can_store:
            return

        def done(profiles):
            self.profiles = profiles
            self._render_profiles()
            self._status(f'已加载 {len(profiles)} 个配置|Loaded {len(profiles)} profiles', 100)
        self._run('正在读取 Usque 配置…|Reading Usque profiles…', lambda _t, _e: self._store().list_profiles(), done)

    def probe_profiles(self):
        profiles = [p for p in self.profiles if p.source == 'openvpn_custom']
        if not profiles:
            self._status('暂无 OpenVPN 配置|No OpenVPN profiles to probe')
            return
        nodes = [VpnGateNode('', '', p.host, '', udp_port=p.port, tcp_port=p.port, protocol=p.protocol) for p in profiles]
        for p, n in zip(profiles, nodes):
            n.probe_ok, n.probe_rtt_ms = self.health.get(p.id, (None, None))

        def done(results):
            self.health.update({p.id: (n.probe_ok, n.probe_rtt_ms) for p, n in zip(profiles, results)})
            self._render_profiles()
            self.log_message(f'已测活 {len(results)} 个配置|Probe results for {len(results)} profiles')
        self._probe(nodes, done)

    def select_dead(self):
        self.profile_tree.selection_set([p.id for p in self.profiles
            if not p.is_active and self.health.get(p.id, (None, None))[0] is False])

    def delete_profiles(self):
        selected = set(self.profile_tree.selection())
        ids = [p.id for p in self.profiles if p.id in selected and not p.is_active]
        if self.busy or self.demo_mode:
            return
        if not ids:
            self._status('请选择非当前配置|Select inactive profiles to delete')
            return
        if not messagebox.askyesno(self.tr('删除 Usque 配置|Delete Usque profiles'),
                                   self.tr(f'删除 {len(ids)} 个非当前配置？|Delete {len(ids)} inactive profiles?'), parent=self):
            return

        def work(token, emit):
            store = self._store()
            for key in ids:
                if token.is_set():
                    break
                try:
                    store.remove_profile(key)  # Rechecks active IDs under the store lock.
                except Exception as exc:
                    emit('log', f'删除失败 · {exc}|Delete failed · {exc}')
            return store.list_profiles()

        def done(profiles):
            self.profiles = profiles
            self._render_profiles()
        self._run('正在删除配置…|Deleting profiles…', work, done)

    def _browse_output(self):
        if self.demo_mode:
            return
        selected = filedialog.askdirectory(parent=self, title=self.tr('选择 Android 输出目录|Choose Android output folder'))
        if selected:
            self.output.set(selected)

    def export_bundle(self):
        targets = self._targets()
        if not self._need_nodes(targets):
            return
        raw = self.output.get().strip()
        if not raw:
            self._status('请选择输出目录|Choose an output folder')
            return
        parent = Path(raw).expanduser().absolute()
        make_zip = self.zip.get()
        url, proxy = self._source()
        items = [(n, self._name(n)) for n in targets]

        def work(token, emit):
            profiles = []
            for i, (node, name) in enumerate(items, 1):
                if token.is_set():
                    return None
                emit('progress', f'正在准备配置 {i}/{len(items)}|Preparing profile {i}/{len(items)}', (i-1)/len(items)*100)
                profiles.append((name, download_node_ovpn(node, base_url=url, proxy=proxy)))
            if token.is_set():
                return None
            folder = parent / datetime.now().strftime('Usque_VPNGate_%Y%m%d_%H%M%S_%f')
            return AndroidBatchExporter().export_bundle(profiles, bundle_dir=folder,
                                                        zip_path=folder.with_suffix('.zip') if make_zip else None)

        def done(result):
            if result is not None:
                self.bundle = result.bundle_dir
                self._draw_bundle()
                self.log_message(f'批量包已生成 · {len(result.files)} 个配置|Bundle exported · {len(result.files)} profiles')
                if result.zip_path:
                    self.log_message(f'ZIP 已生成 · {result.zip_path}|ZIP saved · {result.zip_path}')
        self._run('正在生成 Android 批量包…|Building Android bundle…', work, done)

    def refresh_devices(self):
        def done(found):
            self.devices = {f"{(d.model or 'Android').replace('_', ' ')} ({d.serial})": d.serial
                            for d in found if d.state == 'device'}
            self.device_box.configure(values=tuple(self.devices))
            if self.device.get() not in self.devices:
                self.device.set(next(iter(self.devices), ''))
            self._status(f'已授权设备 {len(self.devices)}/{len(found)}|Authorized devices {len(self.devices)}/{len(found)}', 100)
        self._run('正在查找 ADB 设备…|Finding ADB devices…', lambda _t, _e: list_adb_devices(), done)

    def push_bundle(self):
        serial = self.devices.get(self.device.get())
        if self.bundle is None or not serial:
            self._status('请生成批量包并选择已授权的设备|Export a bundle and select an authorized device first')
            return
        folder, remote = self.bundle, self.remote.get().strip()

        def done(result):
            if result is None:
                return
            self._status(f'ADB 已推送 {len(result.pushed)}，失败 {len(result.failed)}|ADB pushed {len(result.pushed)}, failed {len(result.failed)}', 100)
            self.log_message(self.status)
            for filename, error in result.failed.items():
                self.log_message(f'{filename} · {error}')
        self._run('正在通过 ADB 推送…|Transferring via ADB…', lambda token, _e: None if token.is_set() else
                  push_bundle_via_adb(folder, serial=serial, remote_dir=remote), done)


def launch_gui() -> None:
    VpnGateUsqueApp().mainloop()
