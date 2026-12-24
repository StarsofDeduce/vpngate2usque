# vpngate2usque

[简体中文](README.md) | **English**

> This project is primarily maintained in Chinese ([README.md](README.md)).

A zero-dependency pure Python tool for batch-filtering [VPNGate](https://www.vpngate.net/) relays, running real **OpenVPN protocol handshake probes**, exporting IP-based `.ovpn` files, and **natively encrypting & importing profiles into the Windows [Usque](https://github.com/GeorgeXie2333/usque-app) chain-proxy store**.

Includes both a **dark-themed Desktop GUI (Tkinter)** and a **scriptable CLI**.

---

## Key Features

- **Complete Relay Discovery**: Parses both the `vpngate.net/en/` HTML table and the `/api/iphone/` CSV feed to recover full **UDP** port coverage (most UDP relays are omitted from the CSV API) and downloads **IP-based** `.ovpn` files (instead of DDNS hostnames).
- **Multi-Dimensional Filtering & Sorting**:
  - Country / region (supports English names, ISO codes, and Chinese aliases such as `JP,US`, `Japan`, or `日本,美国`)
  - Uptime bounds in days (sorted by lowest uptime first by default to prioritize fresher volunteer residential IPs)
  - Protocol (`udp` by default, or `tcp` / `both`)
  - Minimum speed (Mbps), maximum listed ping (ms), maximum sessions, minimum score
  - Optional exclusion of University of Tsukuba public relays (`public-vpn-*`)
- **Real OpenVPN Handshake Probing**: Sends `P_CONTROL_HARD_RESET_CLIENT_V2` packets and verifies `P_CONTROL_HARD_RESET_SERVER_V2` responses concurrently, supporting both direct connections and SOCKS5 proxies (including `UDP ASSOCIATE`, with auto-detection for local proxies or Usque's `127.0.0.1:1080`).
- **Native Windows Usque Import & Management**:
  - Default naming template `{country} {ip}` (e.g., `Japan 203.0.113.18`), fully customizable;
  - 100% compatible with Usque's OpenVPN directive allowlist, Record v3 schema, Windows DPAPI encryption (`Usque/chain-profiles/v1/{uuid}`), and `catalog.json.lock` atomic writes;
  - Built-in deduplication (with optional overwrite) plus an **Imported Profiles** management tab to batch-probe and safely prune dead entries (automatically protecting the currently active profile).

---

## Screenshots

### Desktop GUI — Filter, Probe, Export & Batch Import
![GUI Main](docs/gui_main.png)

### Desktop GUI — Usque Imported Profile Management
![GUI Usque Manager](docs/gui_usque.png)

### CLI Mode
![CLI Preview](docs/cli_preview.png)

---

## Requirements

- **OS**: Windows 10 / 11 (required for native Windows DPAPI import into Usque; filtering, probing, and `.ovpn` export work cross-platform)
- **Python**: Python 3.10+ (standard library only — no `pip install` needed)
- **Usque**: [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app) Windows client

---

## Quick Start

### 1. Desktop GUI (Recommended, No Console Window)

Double-click any launcher in the repository root:

- `start_gui.bat` (recommended — silently launches via `pythonw`)
- `start_gui.pyw`
- `启动VPNGate导入工具.bat`

Or launch from a terminal:

```powershell
python vpngate_to_usque.py
```

### 2. Batch CLI Mode

```powershell
# List currently online countries/regions on VPNGate
python vpngate_to_usque.py --list-countries

# Filter Japan UDP relays with uptime <= 7 days, probe OpenVPN handshake, import top 5 to Usque
python vpngate_to_usque.py -c JP --max-days 7 --proto udp --probe --limit 5 --import-usque

# Multi-region filter + export .ovpn files + import to Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 --proto udp --probe --export-dir .\exported_ovpn --import-usque

# List chain profiles currently stored in local Usque
python vpngate_to_usque.py --list-usque

# Probe all imported OpenVPN profiles in Usque and remove unreachable ones (skips active profile)
python vpngate_to_usque.py --prune-dead
```

---

## Common CLI Options

| Option | Description |
| --- | --- |
| `--gui` | Launch the desktop GUI (also the default when invoked with no arguments) |
| `-c, --country` | Filter countries/regions (comma-separated, e.g., `JP,US` or `Japan,United States`) |
| `--max-days` / `--min-days` | Upper / lower uptime limit in days (sorted ascending by uptime by default) |
| `--proto` | Protocol filter: `udp` (default) / `tcp` / `both` |
| `--min-speed` / `--max-ping` | Minimum bandwidth (Mbps) / maximum listed ping (ms) |
| `--exclude-public` | Exclude `public-vpn-*` academic public relays |
| `--probe` | Run real OpenVPN handshake probes and keep only reachable relays |
| `--probe-proxy` | SOCKS5 proxy for probing: `auto` / `direct` / `socks5://127.0.0.1:7890` |
| `--name-template` | Profile naming template, default `{country} {ip}` (supports `{country}`, `{country_short}`, `{ip}`, `{port}`, `{proto}`, `{days}`) |
| `--limit` | Maximum number of relays to export/import (`0` = unlimited) |
| `--export-dir` | Directory to batch-export `.ovpn` files |
| `--import-usque` | Automatically batch-import into local Usque chain profiles |
| `--replace` | Overwrite matching endpoint/name already in Usque (default skips duplicates) |
| `--list-usque` / `--prune-dead` | List / probe & prune dead OpenVPN profiles in local Usque |

---

## Multi-Client Integration & Collaboration

Currently, `vpngate2usque` natively imports verified VPNGate OpenVPN profiles into **Usque on Windows** and supports batch-exporting standard `.ovpn` files for other clients.

We warmly welcome **client maintainers and open-source contributors** interested in collaborating to expand one-click import adapters and cross-platform support, including:

- **Cross-Platform Usque Support**: macOS (Keychain), Linux (Secret Service), and Android batch sync/import
- **Additional VPN & Proxy Clients**: Adapters and config converters for OpenVPN GUI, OpenVPN Connect, Tunnelblick, SoftEther, sing-box / Mihomo / Clash ecosystem, v2rayN, NekoRay / NekoBox, etc.
- **Modular Plugin Architecture**: Decoupling relay discovery, protocol probing, and target-client adapters so new sources and clients can be plugged in cleanly

If you maintain a client or would like to collaborate on multi-client support, feel free to open an **Issue** to discuss ideas or submit a **Pull Request**!

---

## Disclaimer

This project is intended solely for educational and network research purposes. Please comply with local laws and the terms of service of VPNGate and Usque. Never transmit sensitive personal data or critical account credentials over public volunteer VPN relays.
