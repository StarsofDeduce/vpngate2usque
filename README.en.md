<div align="center">

# vpngate2usque

**Zero-dependency Python tool for VPNGate relay filtering, real OpenVPN handshake probing, and native Windows Usque encrypted import**

<sub>Dual-source UDP discovery · Real OpenVPN control-packet probing · Native Windows DPAPI storage · Dark GUI & Batch CLI</sub>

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
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/Mode-GUI%20%2B%20CLI-2782d5?style=flat-square" alt="GUI and CLI">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square" alt="MIT License"></a>
</p>

</div>

---

## Overview

`vpngate2usque` is a pure Python standard-library (**zero third-party dependencies**) utility for batch-filtering [VPNGate](https://www.vpngate.net/) volunteer relays, running real **OpenVPN protocol handshake probes**, exporting IP-based `.ovpn` files, and **natively encrypting & importing profiles via Windows DPAPI into the local [Usque](https://github.com/GeorgeXie2333/usque-app) chain-proxy store**.

It ships with both a **dark-themed Desktop GUI (Tkinter)** and a **scriptable CLI** for interactive browsing or automated batch pipelines.

---

## Key Features

| Module | Capabilities | Technical Highlights |
| :--- | :--- | :--- |
| **Dual-Source Relay Discovery** | Parses both `vpngate.net/en/` HTML tables and `/api/iphone/` CSV | Recovers **UDP** relay ports largely omitted from the CSV API and fetches **IP-based** `.ovpn` configs instead of DDNS hostnames |
| **Multi-Dimensional Filtering** | Country/region, uptime bounds, protocol, speed, ping, sessions, score | Accepts ISO codes, English names, and Chinese aliases (`JP,US`, `Japan`, `日本,美国`); sorts ascending by uptime by default to prefer fresher residential IPs; optionally excludes `public-vpn-*` relays |
| **Real OpenVPN Handshake Probe** | Concurrent `P_CONTROL_HARD_RESET_CLIENT_V2` probes | Verifies `P_CONTROL_HARD_RESET_SERVER_V2` replies over direct sockets or SOCKS5 proxies (including `UDP ASSOCIATE`, auto-detecting local proxies or Usque's `127.0.0.1:1080`) |
| **Native Windows Usque Store** | Custom naming, deduplication, atomic writes & dead-profile pruning | Matches Usque's OpenVPN directive allowlist, Record v3 schema, Windows DPAPI (`Usque/chain-profiles/v1/{uuid}`), and `catalog.json.lock`; protects the currently selected profile |

---

## How It Works

```mermaid
flowchart LR
    A["Dual Fetch<br/>HTML + CSV"] --> B["Filter & Sort<br/>Region · Days · UDP"]
    B --> C["OpenVPN<br/>Handshake Probe"]
    C --> D["Export .ovpn"]
    C --> E["DPAPI Import<br/>to Usque"]
```

---

## Screenshots

<table>
  <tr>
    <td align="center"><strong>Desktop GUI · Filter, Probe, Export & Batch Import</strong></td>
    <td align="center"><strong>Desktop GUI · Imported Profile Probe & Pruning</strong></td>
  </tr>
  <tr>
    <td><img src="./docs/gui_main.png" alt="Desktop GUI Main"></td>
    <td><img src="./docs/gui_usque.png" alt="Desktop GUI Usque Manager"></td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="CLI Preview" width="88%">
  <br>
  <sub>Batch CLI filtering, concurrent handshake probing, and Usque import output</sub>
</p>

---

## Requirements

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Operating System** | Windows 10 / 11 | Required for native Windows DPAPI import into Usque; relay discovery, probing, and `.ovpn` export work cross-platform |
| **Python** | Python `3.10+` | Standard library only — zero `pip install` required |
| **Target Client** | [Usque Windows Client](https://github.com/GeorgeXie2333/usque-app) | Needed only for `--import-usque`, `--list-usque`, and `--prune-dead` |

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
# List currently online countries/regions on VPNGate
python vpngate_to_usque.py --list-countries

# Filter Japan UDP relays with uptime <= 7 days, probe OpenVPN handshake, import top 5 to Usque
python vpngate_to_usque.py -c JP --max-days 7 --proto udp --probe --limit 5 --import-usque

# Multi-region filter + export .ovpn files + import to Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# List chain profiles currently stored in local Usque
python vpngate_to_usque.py --list-usque

# Probe all imported OpenVPN profiles in Usque and remove unreachable ones (skips active profile)
python vpngate_to_usque.py --prune-dead
```

---

## CLI Options

| Option | Description | Default / Example |
| :--- | :--- | :--- |
| `--gui` | Launch the desktop GUI | Default when invoked without arguments |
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
| `--import-usque` | Automatically encrypt & import into local Usque chain profiles | Off |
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
│   ├── usque_store.py          # Record v3, Windows DPAPI encryption & atomic lock store
│   ├── cli.py                  # CLI parser & batch orchestration
│   └── gui.py                  # Dark Tkinter GUI & Usque profile manager
├── docs/                       # GUI and CLI screenshots
└── LICENSE                     # MIT License
```

</details>

---

## Multi-Client Integration & Collaboration

Currently, `vpngate2usque` natively imports verified VPNGate OpenVPN profiles into **Usque on Windows** while exporting standard `.ovpn` files for any other client.

We warmly welcome **VPN/proxy client maintainers and open-source contributors** to collaborate on expanding multi-client and cross-platform adapters:

- **Cross-Platform Usque Support**: macOS (Keychain), Linux (Secret Service), and Android batch sync/import
- **Additional OpenVPN & Proxy Clients**: Converters and auto-import adapters for OpenVPN GUI, OpenVPN Connect, Tunnelblick, SoftEther, sing-box / Mihomo / Clash ecosystem, v2rayN, NekoRay / NekoBox, etc.
- **Modular Plugin Architecture**: Decoupling relay discovery, protocol probing, and target-client importers for pluggable sources and destinations

Feel free to open an **Issue** to discuss ideas or submit a **Pull Request**.

---

## Disclaimer & License

> [!WARNING]
> This project is intended strictly for educational and network research purposes. Comply with local laws and the terms of service of VPNGate and Usque. **Never transmit sensitive personal data or critical account credentials over public volunteer VPN relays.**

Released under the [MIT License](./LICENSE).
