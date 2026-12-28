"""GUI workflows using Tk and synthetic data, with no machine-store I/O."""
from dataclasses import replace
import json
import re
import tempfile
from pathlib import Path
import threading
import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from vpngate_usque import gui
from vpngate_usque.usque_store import UsqueProfileInfo
from vpngate_usque.vpngate import FILTER_PRESETS, VpnGateNode


def nodes():
    return [
        VpnGateNode('Japan', 'JP', '203.0.113.10', '', udp_port=1194, tcp_port=443,
                    speed_mbps=120, ping_ms=24, uptime_days=.5, probe_ok=True, probe_rtt_ms=168),
        VpnGateNode('United States', 'US', '203.0.113.11', '', udp_port=1194,
                    speed_mbps=200, ping_ms=66, uptime_days=2, probe_ok=False),
        VpnGateNode('South Korea', 'KR', '203.0.113.12', '', udp_port=1194,
                    speed_mbps=40, ping_ms=101, uptime_days=9),
    ]


class GuiSmokeTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(gui, 'create_store_for_client', side_effect=AssertionError('Unexpected access to real store'))
        self.store_factory = patcher.start()
        self.addCleanup(patcher.stop)
        try:
            self.app = gui.VpnGateUsqueApp(demo_mode=True)
        except tk.TclError as exc:
            if any(text in str(exc).lower() for text in ('display', 'window server', 'screen')):
                self.skipTest(f'Tk display unavailable: {exc}')
            raise
        self.app.withdraw()
        self.addCleanup(self.app.destroy)
        self.tk_errors = []
        self.app.report_callback_exception = lambda *args: self.tk_errors.append(args)
        self.addCleanup(lambda: self.assertEqual(self.tk_errors, []))

    def wait_until(self, predicate):
        deadline = time.monotonic() + 3
        while not predicate() and time.monotonic() < deadline:
            self.app.update()
            time.sleep(.01)
        self.assertTrue(predicate())

    def test_views_targets_and_language(self):
        a = self.app
        self.assertEqual(len(a.tabs), 3)
        a.set_nodes(nodes())
        a.select_nodes('alive')
        for client in ('windows', 'macos', 'linux', 'android'):
            a.switch_client(client)
            self.assertEqual(a.client, client)
            self.assertEqual(a._can_store, client == a.host)
            for i in range(3):
                a.show_tab(i)
                self.assertEqual(a.page, i)
                self.assertEqual(a.tabs[i].winfo_manager(), 'pack')
        self.assertIn('已选 1', a.android_counts['text'])
        a.toggle_language()
        self.assertEqual(a.lang, 'en')
        self.assertEqual(a.nav[0][0]['text'], 'Discovery & Import')
        self.assertIn('1 checked', a.android_counts['text'])
        self.assertEqual(a.page, 2)
        a.toggle_language()
        self.assertEqual(a.lang, 'zh')
        self.store_factory.assert_not_called()

    def test_presets_sort_check_and_log_drawer(self):
        a = self.app
        a.set_nodes(nodes())
        expected_counts = (1, 2, 3, 3)
        for preset, count in zip(FILTER_PRESETS, expected_counts):
            a.apply_preset(preset.id)
            self.assertEqual(len(a.tree.get_children()), count)
            self.assertEqual(a.sort_key, preset.sort_by)
        a._sort('speed')
        self.assertTrue(a.tree.get_children()[0].startswith('203.0.113.11:'))
        self.assertIn('▼', a.tree.heading('speed')['text'])
        iid = a.tree.get_children()[0]
        a.tree.focus(iid)
        a._check_space(None)
        self.assertIn(iid, a.checked)
        a.toggle_node(iid)
        self.assertFalse(a.checked)
        a.select_nodes('all')
        self.assertEqual(len(a.checked), 3)
        a.select_nodes('alive')
        self.assertEqual(len(a.checked), 1)
        a.log_message('演示|Demo', '09:00:00')
        a.toggle_logs()
        self.assertFalse(a.drawer.winfo_manager())
        a.toggle_language()
        a.toggle_logs()
        self.assertEqual(a.drawer.winfo_manager(), 'pack')
        self.assertIn('Demo', a.log.get('1.0', 'end'))

    def test_live_theme_preserves_widgets_and_state(self):
        a = self.app
        a.deiconify()
        a.set_nodes([replace(nodes()[0], ip=f'203.0.113.{i}') for i in range(10, 50)])
        a.select_nodes('alive')
        a.profiles = [UsqueProfileInfo('demo', '', '', 'Demo', 'udp', 'openvpn_custom',
                                       '198.51.100.1', 1194, 'ipv4', True)]
        a.toggle_language()
        a.update()
        tree = a.tree
        iid = tree.get_children()[19]
        tree.selection_set(iid)
        tree.focus(iid)
        tree.yview_moveto(.4)
        tree.xview_moveto(.25)
        a.update_idletasks()
        yview, xview = tree.yview(), tree.xview()
        self.assertGreater(yview[0], 0)
        a.profile_tree.selection_set('demo')
        a.log_message('演示|Demo', '09:00:00')
        a._status('正在运行|Running', 50)
        a._lock(True)
        checked = a.checked.copy()
        popdown = a.tk.call('ttk::combobox::PopdownWindow', a.device_box)
        box = f'{popdown}.f.l'
        a.theme_button.invoke()
        self.assertEqual(a.theme_name, 'light')
        self.assertEqual(a.theme_button['text'], 'Dark')
        self.assertIs(a.tree, tree)
        self.assertEqual((tree.selection(), tree.focus(), tree.yview(), tree.xview()),
                         ((iid,), iid, yview, xview))
        a.show_tab(2)
        for theme in ('dark', 'light', 'dark'):
            a.set_theme(theme, persist=False)
            c = gui.THEMES[theme]
            self.assertEqual(a['bg'], c['bg'])
            self.assertEqual(a.log['fg'], c['heading_fg'])
            self.assertEqual(a.progress_fill['bg'], c['accent'])
            self.assertEqual(str(tree.tag_configure('1-good', 'background')), c['alternate'])
            self.assertEqual(str(tree.tag_configure('1-good', 'foreground')), c['ok'])
            style = ttk.Style(a)
            self.assertEqual(style.lookup('Treeview', 'background', ('selected',)), c['selection'])
            self.assertEqual(style.lookup('Treeview', 'foreground', ('selected',)), c['text'])
            self.assertEqual(style.lookup('Treeview.Heading', 'foreground'), c['heading_fg'])
            self.assertEqual(style.lookup('TCombobox', 'fieldbackground', ('readonly',)), c['field'])
            self.assertEqual(style.lookup('Vertical.TScrollbar', 'background', ('active',)), c['thumb_hover'])
            self.assertEqual(a.tk.call(box, 'cget', '-background'), c['field'])
            self.assertEqual(a.tk.call(box, 'cget', '-selectforeground'), c['text'])
            self.assertEqual(a._icon_img.get(16, 5), tuple(bytes.fromhex(c['accent'][1:])))
        self.assertEqual(a.page, 2)
        self.assertEqual(a.lang, 'en')
        self.assertEqual(a.checked, checked)
        self.assertEqual(a.profile_tree.selection(), ('demo',))
        self.assertEqual(a.cancel_inline['state'], 'normal')
        self.assertIn('Demo', a.log.get('1.0', 'end'))
        a.set_theme('unknown')
        self.assertEqual(a.theme_name, 'dark')
        self.store_factory.assert_not_called()

    def test_demo_theme_never_accesses_preferences(self):
        with (
            patch.object(gui, 'default_ui_config_path') as path,
            patch.object(gui, 'load_saved_theme') as load,
            patch.object(gui, 'save_theme_preference') as save,
            patch.object(gui, 'detect_system_theme') as detect,
        ):
            app = gui.VpnGateUsqueApp(demo_mode=True, theme='light')
            try:
                self.assertEqual(app.theme_name, 'light')
                app.toggle_theme()
                self.assertEqual(app.theme_name, 'dark')
                self.assertEqual(app.theme_button['text'], '浅色')
            finally:
                app.destroy()
            for call in (path, load, save, detect):
                call.assert_not_called()

    def test_normal_startup_precedence_and_toggle_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'ui.json'
            cases = [('light', b'{"theme": "dark"}', 'light'),
                     (None, b'{"theme": "dark"}', 'dark'),
                     (None, b'broken JSON', 'light')]
            for explicit, data, expected in cases:
                with self.subTest(explicit=explicit, data=data):
                    config.write_bytes(data)
                    with (
                        patch.object(gui, 'detect_system_theme', return_value='light') as fallback,
                        patch.object(gui, 'detect_http_proxy', return_value=None),
                        patch.object(gui, 'detect_default_client', return_value='windows'),
                        patch.object(gui, 'default_client_paths', return_value=(Path(directory), None)),
                    ):
                        app = gui.VpnGateUsqueApp(theme=explicit, config_path=config)
                        try:
                            self.assertEqual(app.theme_name, expected)
                            self.assertEqual(fallback.call_count, int(data == b'broken JSON'))
                            app.set_theme('dark', persist=False)
                            self.assertEqual(config.read_bytes(), data)
                            app.toggle_theme()
                            self.assertEqual(gui.load_saved_theme(config), 'light')
                        finally:
                            app.destroy()
        self.store_factory.assert_not_called()

    def test_open_preview_repaints(self):
        a = self.app
        a.deiconify()
        a.demo_mode = False
        config = 'client\nproto udp\nremote 203.0.113.10 1194\n'
        with patch.object(gui, 'download_node_ovpn', return_value=config):
            a.preview_ovpn(nodes()[0])
            self.wait_until(lambda: not a.busy)
        dialog = next(w for w in a.winfo_children() if isinstance(w, tk.Toplevel))
        self.assertEqual(a.grab_current(), dialog)
        a.set_theme('light', persist=False)
        self.assertEqual(dialog['bg'], gui.THEMES['light']['bg'])
        card = dialog.winfo_children()[0]
        self.assertEqual(card['bg'], gui.THEMES['light']['card'])
        self.assertEqual(card.winfo_children()[0]['fg'], gui.THEMES['light']['tint_fg'])
        self.assertEqual(a.grab_current(), dialog)
        dialog.destroy()

    def test_active_colors_exclude_warm_orange(self):
        a = self.app
        style = ttk.Style(a)
        for theme, palette in gui.THEMES.items():
            a.set_theme(theme, persist=False)
            colors = list(palette.values())
            widgets = [a]
            while widgets:
                widget = widgets.pop()
                widgets.extend(widget.winfo_children())
                colors.extend(str(widget[key]) for key in getattr(widget, '_theme_tokens', {}))
            for name in ('TCombobox', 'Treeview', 'Treeview.Heading', 'Horizontal.TScrollbar', 'Vertical.TScrollbar'):
                colors.extend(str(value) for value in (style.configure(name) or {}).values())
                for mapping in style.map(name).values():
                    colors.extend(str(entry[-1]) for entry in mapping)
            for color in colors:
                if re.fullmatch(r'#[0-9a-f]{6}', color, re.I):
                    r, g, b = bytes.fromhex(color[1:])
                    self.assertFalse(r > g > b and r - b >= 20, color)

    def test_cancel_batch_preserves_completed_results(self):
        a = self.app
        a.set_nodes(nodes())
        a.demo_mode = False
        entered = threading.Event()
        cancelled = threading.Event()

        def probe(batch, *, socks5_proxy, on_progress, cancel_event):
            batch[0].probe_ok, batch[0].probe_rtt_ms = True, 123
            on_progress(1, len(batch), batch[0])
            entered.set()
            if cancel_event.wait(2):
                cancelled.set()
            return batch

        with patch.object(gui, 'detect_probe_socks5_proxy', return_value=None), patch.object(gui, 'probe_nodes_batch', side_effect=probe):
            a.probe_nodes()
            self.wait_until(entered.is_set)
            self.assertEqual(a.cancel_inline['state'], 'normal')
            a.cancel_inline.invoke()
            self.wait_until(lambda: not a.busy)
        self.assertTrue(cancelled.is_set())
        self.assertEqual(a.nodes[0].probe_rtt_ms, 123)
        self.assertIn('已取消', a.status_label['text'])

    def test_delete_skips_active_profile(self):
        a = self.app
        a.profiles = [UsqueProfileInfo(str(i), '', '', f'Profile {i}', 'udp', 'openvpn_custom',
                                     f'198.51.100.{i}', 1194, 'ipv4', i == 1) for i in (1, 2)]
        a._render_profiles()
        a.profile_tree.selection_set(('1', '2'))
        a.demo_mode = False
        store = Mock()
        store.list_profiles.return_value = a.profiles[:1]
        self.store_factory.side_effect = None
        self.store_factory.return_value = store
        with patch.object(gui.messagebox, 'askyesno', return_value=True):
            a.delete_profiles()
            self.wait_until(lambda: not a.busy)
        store.remove_profile.assert_called_once_with('2')
        self.store_factory.assert_called_once_with('windows', data_dir=a.paths['windows'])
        self.assertEqual(a.profile_tree.get_children(), ('1',))

    def test_android_workflow_passes_checked_profiles_and_serial(self):
        a = self.app
        a.set_nodes(nodes())
        a.select_nodes('alive')
        a.switch_client('android')
        a.import_nodes()
        self.assertEqual(a.page, 2)
        a.demo_mode = False
        device = SimpleNamespace(model='Pixel_9', serial='emulator-5554', state='device')
        with patch.object(gui, 'list_adb_devices', return_value=[device]):
            a.refresh_devices()
            self.wait_until(lambda: not a.busy)
        self.assertEqual(a.device.get(), 'Pixel 9 (emulator-5554)')
        with patch.object(gui, 'download_node_ovpn', return_value='synthetic config') as download, \
             patch.object(gui, 'AndroidBatchExporter') as exporter:
            method = exporter.return_value.export_bundle
            method.side_effect = lambda profiles, bundle_dir, zip_path: SimpleNamespace(
                files=['Japan.ovpn'], bundle_dir=bundle_dir, zip_path=zip_path)
            a.export_bundle()
            self.wait_until(lambda: not a.busy)
        download.assert_called_once()
        self.assertEqual(method.call_args.args[0], [('Japan 203.0.113.10', 'synthetic config')])
        self.assertEqual(Path(a.bundle).with_suffix('.zip'), method.call_args.kwargs['zip_path'])
        result = SimpleNamespace(pushed=['Japan.ovpn'], failed={})
        with patch.object(gui, 'push_bundle_via_adb', return_value=result) as push:
            a.push_bundle()
            self.wait_until(lambda: not a.busy)
        push.assert_called_once_with(a.bundle, serial='emulator-5554', remote_dir=gui.REMOTE)
        self.store_factory.assert_not_called()


class ThemePreferenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / 'settings' / 'ui.json'

    def test_round_trip_and_bad_data(self):
        self.assertIsNone(gui.load_saved_theme(self.config))
        gui.save_theme_preference('light', self.config)
        self.assertEqual(gui.load_saved_theme(self.config), 'light')
        self.assertEqual(json.loads(self.config.read_bytes()), {'theme': 'light'})
        gui.save_theme_preference('invalid', self.config)
        self.assertEqual(gui.load_saved_theme(self.config), 'light')
        gui.save_theme_preference('dark', self.config)
        self.assertEqual(gui.load_saved_theme(self.config), 'dark')
        for invalid in (b'{broken', b'\xff', b'[]', b'{"theme": "custom"}', b' ' * 5000):
            with self.subTest(data=invalid[:30]):
                self.config.write_bytes(invalid)
                self.assertIsNone(gui.load_saved_theme(self.config))

    def test_failed_replace_preserves_preference_and_cleans_temp(self):
        gui.save_theme_preference('dark', self.config)
        with patch.object(gui.os, 'replace', side_effect=PermissionError):
            gui.save_theme_preference('light', self.config)
        self.assertEqual(gui.load_saved_theme(self.config), 'dark')
        self.assertEqual(list(self.config.parent.iterdir()), [self.config])

    def test_symlink_refusal(self):
        target = self.root / 'target' / 'ui.json'
        gui.save_theme_preference('dark', target)
        file_link = self.root / 'ui.json'
        dir_link = self.root / 'settings'
        try:
            file_link.symlink_to(target)
            dir_link.symlink_to(target.parent, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f'Symlink creation unavailable: {exc}')
        for path in (file_link, self.config):
            with self.subTest(path=path.name):
                self.assertIsNone(gui.load_saved_theme(path))
                gui.save_theme_preference('light', path)
                self.assertEqual(gui.load_saved_theme(target), 'dark')
        self.assertTrue(file_link.is_symlink() and dir_link.is_symlink())

    def test_windows_system_theme(self):
        registry = MagicMock()
        handle = registry.OpenKey.return_value.__enter__.return_value
        with patch.object(gui.sys, 'platform', 'win32'), patch.dict(gui.sys.modules, winreg=registry):
            for value, theme in ((1, 'light'), (0, 'dark'), (7, 'dark')):
                registry.QueryValueEx.return_value = (value, registry.REG_DWORD)
                self.assertEqual(gui.detect_system_theme(), theme)
            registry.OpenKey.assert_called_with(registry.HKEY_CURRENT_USER,
                r'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize')
            registry.QueryValueEx.assert_called_with(handle, 'AppsUseLightTheme')
            registry.OpenKey.side_effect = PermissionError
            self.assertEqual(gui.detect_system_theme(), 'dark')
        with patch.object(gui.sys, 'platform', 'linux'):
            self.assertEqual(gui.detect_system_theme(), 'dark')


if __name__ == '__main__':
    unittest.main()
