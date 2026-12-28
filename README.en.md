<div align="center">

# vpngate2usque

**Zero-dependency Python tool for VPNGate filtering, OpenVPN handshake probing, and import into all four Usque clients**

<sub>Dual-source UDP discovery · Real OpenVPN handshake probes · Desktop encrypted stores · Android Batch Import</sub>

<p>
  <a href="./README.md">简体中文</a>
  &nbsp;·&nbsp;
  <strong>English</strong>
  &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a>
  &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a>
</p>

<p>
  <a href="#key-features">Key Features</a>
  &nbsp;·&nbsp;
  <a href="#how-it-works">How It Works</a>
  &nbsp;·&nbsp;
  <a href="#supported-usque-clients-matrix">Supported Usque Clients Matrix</a>
  &nbsp;·&nbsp;
  <a href="#screenshots">Screenshots</a>
  &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;·&nbsp;
  <a href="#cli-options">CLI Options</a>
  &nbsp;·&nbsp;
  <a href="#multi-client-integration--collaboration">Collaboration</a>
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(Stdlib)-10b981?style=flat-square" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-0078D6?style=flat-square" alt="Windows, macOS, Linux, Android">
  <img src="https://img.shields.io/badge/Mode-GUI%20%2B%20CLI-2782d5?style=flat-square" alt="GUI and CLI">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square" alt="MIT License"></a>
</p>

</div>

---

## Overview

`vpngate2usque` is a pure Python standard-library (**zero third-party dependencies**) utility for batch-filtering [VPNGate](https://www.vpngate.net/) volunteer relays, running real **OpenVPN protocol handshake probes**, exporting IP-based `.ovpn` files. The tool supports native encrypted desktop import and Android Batch Import.

The **Tkinter desktop GUI** and **scriptable CLI** require no third-party pip packages. Switch between **Cool Dark** and **Crisp Light** with one click. The GUI automatically saves your preference locally and uses DWM on Windows to match the title bar to your theme.

---

## Key Features

| Module | Capabilities | Technical Highlights |
| :--- | :--- | :--- |
| **Dual-Source Relay Discovery** | Parses both `vpngate.net/en/` HTML tables and `/api/iphone/` CSV | Recovers **UDP** relay ports largely omitted from the CSV API and fetches **IP-based** `.ovpn` configs instead of DDNS hostnames |
| **Multi-Dimensional Filtering** | Country/region, uptime bounds, protocol, speed, ping, sessions, score | Accepts ISO codes, English names, and Chinese aliases (`JP,US`, `Japan`, `日本,美国`); sorts ascending by uptime by default to prefer fresher residential IPs; optionally excludes `public-vpn-*` relays |
| **Real OpenVPN Handshake Probe** | Concurrent `P_CONTROL_HARD_RESET_CLIENT_V2` probes | Verifies `P_CONTROL_HARD_RESET_SERVER_V2` replies over direct sockets or SOCKS5 proxies (including `UDP ASSOCIATE`, auto-detecting local proxies or Usque's `127.0.0.1:1080`) |
| **Usque clients** | Custom naming, deduplication, atomic writes & dead-profile pruning | Native read, write, and prune · Android Batch Import |

---

## How It Works

```mermaid
flowchart LR
    A["Dual Fetch<br/>HTML + CSV"] --> B["Filter & Sort<br/>Region · Days · UDP"]
    B --> C["OpenVPN<br/>Handshake Probe"]
    C --> D["Export .ovpn"]
    C --> E["DPAPI / Keychain / Secret Service"]
    C --> F["Android Batch / ADB"]
```

---

## Supported Usque Clients Matrix

| Client | Key protection and default location | Supported operations |
| :--- | :--- | :--- |
| **Windows** | DPAPI · `%LOCALAPPDATA%\Usque\chain-profiles\` | Native read, write, and prune |
| **macOS** | Keychain `vault-key-v1` · `secure-vault-v1.sealed` · AES-256-GCM `USQUE-MACOS-CHAIN` · `~/Library/Application Support/Usque/chain-profiles/` | Native read, write, and prune |
| **Linux** | Secret Service (`libsecret`) · AES-256-GCM `USQUE-LINUX-CHAIN` · `~/.local/share/usque/chain-profiles/` · `~/.config/usque/config.json` | Native read, write, and prune |
| **Android / Android TV** | AndroidKeyStore · ADB → `/sdcard/Download/Usque_VPNGate/` | Usque-validated and sanitized `.ovpn` folder or ZIP. Use `adb push` to copy the files, then select Batch Import in Usque. |

AndroidKeyStore protects keys on the device. A usable encrypted store cannot be created off-device. Desktop store operations require the matching OS and local user account.

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Cool Dark · Discovery &amp; Import</strong><br>
      <img src="./docs/gui_main.png" alt="Cool Dark · Discovery &amp; Import" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Crisp Light · Discovery &amp; Import</strong><br>
      <img src="./docs/gui_light.png" alt="Crisp Light · Discovery &amp; Import" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Usque Profile Manager</strong><br>
      <img src="./docs/gui_usque.png" alt="Usque Profile Manager" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Android / Android TV Batch Import &amp; ADB</strong><br>
      <img src="./docs/gui_android.png" alt="Android / Android TV Batch Import &amp; ADB" width="100%">
    </td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="CLI Preview" width="88%">
  <br>
  <sub>Synthetic CLI example showing filtering, probing, desktop import, and Android ZIP export.</sub>
</p>

---

## Requirements

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Operating System** | Windows, macOS, Linux | Native desktop store operations require the OS key service. Android transfer requires Android Platform Tools and an authorized device. |
| **Python** | Python `3.10+` | Standard library only — zero `pip install` required |
| **Usque clients** | [Usque](https://github.com/GeorgeXie2333/usque-app) | The matching Usque client is required for native store operations or Android Batch Import. |

---

## Quick Start

### Option 1: Desktop GUI (Recommended, No Console Window)

Double-click any launcher in the repository root:

- `start_gui.bat` (recommended — silently launches via `pythonw`)
- `start_gui.pyw`
- `启动VPNGate导入工具.bat`

Or start from a terminal with no arguments:

```powershell
python vpngate_to_usque.py
```

### Option 2: Batch CLI Mode

```powershell
# List supported clients and ADB devices
python vpngate_to_usque.py --list-clients
python vpngate_to_usque.py --list-adb

# List currently online countries/regions on VPNGate
python vpngate_to_usque.py --list-countries

# Apply a preset and import into local Usque
python vpngate_to_usque.py --target auto --preset jp_fresh_udp --probe --limit 5 --import-usque

# Multi-region filter + export .ovpn files + import to Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# List chain profiles currently stored in local Usque
python vpngate_to_usque.py --list-usque

# Probe all imported OpenVPN profiles in Usque and remove unreachable ones (skips active profile)
python vpngate_to_usque.py --prune-dead

# Export an Android bundle or push it to a device
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-dir ./usque_android
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-zip ./usque_android.zip
python vpngate_to_usque.py --target android --preset jp_fresh_udp --adb-push
```

---

## CLI Options

| Option | Description | Default / Example |
| :--- | :--- | :--- |
| `--gui` | Launch the desktop GUI | Default when invoked without arguments |
| `--target` | Select a client. Auto detects the desktop OS | `auto` / `windows` / `macos` / `linux` / `android` |
| `--preset` | Apply a filter preset. Explicit flags take precedence. Use `--no-exclude-public` to keep public relays | `jp_fresh_udp` / `fast_asia_us` / `residential_udp` / `all_reset` |
| `--list-clients` | List clients and default paths | `--list-clients` |
| `--usque-dir`<br>`--usque-config` | Override the data directory or set a separate `config.json` | `--usque-config ~/.config/usque/config.json` |
| `--export-android-dir`<br>`--export-android-zip` | Export a validated and sanitized Android folder or ZIP | `--export-android-zip ./usque_android.zip` |
| `--list-adb` | List connected devices | `--list-adb` |
| `--adb-push` | Push to a phone or TV. A specified export folder must contain no older `.ovpn` files | `--adb-push` |
| `--adb-serial`<br>`--adb-remote-dir` | Set device serial and destination directory | `/sdcard/Download/Usque_VPNGate` |
| `-c, --country` | Filter countries/regions (comma-separated ISO codes, English, or Chinese names) | `JP,US` or `Japan,United States` |
| `--max-days`<br>`--min-days` | Upper / lower uptime bounds in days (sorted ascending by uptime) | `--max-days 7` |
| `--proto` | Protocol filter: `udp` / `tcp` / `both` | `udp` |
| `--min-speed`<br>`--max-ping` | Minimum bandwidth (Mbps) / maximum listed ping (ms) | `--min-speed 50` |
| `--exclude-public` | Exclude `public-vpn-*` academic public relays | Off |
| `--probe` | Run real OpenVPN handshake probes and keep only reachable relays | Off |
| `--probe-proxy` | SOCKS5 proxy for probing: `auto` / `direct` / custom URL | `socks5://127.0.0.1:7890` |
| `--name-template` | Naming template (`{country}`, `{country_short}`, `{ip}`, `{port}`, `{proto}`, `{days}`) | `{country} {ip}` |
| `--limit` | Maximum number of relays to export/import (`0` = unlimited) | `0` |
| `--export-dir` | Target directory to batch-export `.ovpn` files | `.\exported_ovpn` |
| `--import-usque` | Encrypt and import into desktop Usque | Off |
| `--replace` | Overwrite matching endpoint/name already in Usque | Skips duplicates by default |
| `--list-usque`<br>`--prune-dead` | List / probe & prune unreachable OpenVPN profiles in local Usque | On demand |

---

<details>
<summary><strong>Project Structure</strong></summary>

```text
vpngate2usque/
├── vpngate_to_usque.py         # Unified CLI / GUI entry point
├── start_gui.bat               # Silent Windows GUI launcher (pythonw)
├── start_gui.pyw               # Pythonw desktop entry point
├── 启动VPNGate导入工具.bat       # Chinese Windows launcher
├── vpngate_usque/
│   ├── vpngate.py              # Dual-source HTML + CSV scraper & filter engine
│   ├── probe.py                # Concurrent OpenVPN handshake & SOCKS5 UDP ASSOCIATE prober
│   ├── usque_store.py
│   ├── crypto_gcm.py
│   ├── usque_clients.py
│   ├── cli.py                  # CLI parser & batch orchestration
│   └── gui.py                  # Tkinter GUI (Cool Dark & Crisp Light) and Usque profile manager
├── docs/                       # GUI and CLI screenshots
├── tests/
│   ├── test_usque_clients.py   # Multi-platform encrypted stores, AES-GCM & ADB tests
│   ├── test_vpngate_probe.py   # Dual-source fetch, presets & OpenVPN handshake tests
│   ├── test_gui_smoke.py       # Tkinter GUI and multi-view smoke tests
│   └── test_cli_security.py    # CLI flows & automated repo security/privacy audit
└── LICENSE                     # MIT License
```

</details>

---

## Multi-Client Integration & Collaboration

The tool supports native encrypted desktop import and Android Batch Import.

We warmly welcome **VPN/proxy client maintainers and open-source contributors** to collaborate on expanding multi-client and cross-platform adapters:

- **Additional OpenVPN & Proxy Clients**: Converters and auto-import adapters for OpenVPN GUI, OpenVPN Connect, Tunnelblick, SoftEther, sing-box / Mihomo / Clash ecosystem, v2rayN, NekoRay / NekoBox, etc.
- **Modular Plugin Architecture**: Decoupling relay discovery, protocol probing, and target-client importers for pluggable sources and destinations

Feel free to open an **Issue** to discuss ideas or submit a **Pull Request**.

---

## Disclaimer & License

> [!WARNING]
> This project is intended strictly for educational and network research purposes. Comply with local laws and the terms of service of VPNGate and Usque. **Never transmit sensitive personal data or critical account credentials over public volunteer VPN relays.**

Released under the [MIT License](./LICENSE).
