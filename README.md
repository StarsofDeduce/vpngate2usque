# vpngate2usque

**简体中文** | [English](README.en.md)

一个纯 Python（零第三方依赖）的工具，用于从 [VPNGate](https://www.vpngate.net/) 批量筛选节点、执行 **OpenVPN 协议握手测活**、批量导出 IP 版 `.ovpn` 配置，并**一键加密导入到 Windows 本机 [Usque](https://github.com/GeorgeXie2333/usque-app) 链式代理**。

同时提供 **暗色桌面图形界面（Tkinter GUI）** 与 **命令行界面（CLI）**。

---

## 核心特性

- **完整节点抓取**：同时解析 `vpngate.net/en/` 网页表格与 `/api/iphone/` CSV，补全绝大多数仅在网页端展示的 **UDP** 节点端口，下载 **IP 地址版** `.ovpn` 配置（非 DDNS 域名版）。
- **多维度筛选与排序**：
  - 国家 / 地区（支持中英文及 ISO 代码，如 `日本,美国` 或 `JP,US`）
  - 运行时间（天数上下限，默认按运行天数从低到高排序，优先筛选更新鲜的志愿住宅 IP）
  - 协议（默认 `UDP`，也支持 `TCP` / `both`）
  - 最低带宽（Mbps）、最大官网 Ping（ms）、最大会话数、最低评分
  - 可选排除筑波大学公共中继（`public-vpn-*`）
- **真实 OpenVPN 协议握手测活**：发送 `P_CONTROL_HARD_RESET_CLIENT_V2` 控制包并校验服务端回复 `P_CONTROL_HARD_RESET_SERVER_V2`，支持并发直连或通过 SOCKS5 代理（含 `UDP ASSOCIATE`，可自动检测本机代理或 Usque 的 `127.0.0.1:1080`）测活。
- **原生 Usque 批量导入与管理**：
  - 默认命名格式 `{country} {ip}`（例如 `Japan 203.0.113.18`），支持自定义模板；
  - 严格对齐 Usque OpenVPN 配置校验规则、Record v3 结构、Windows DPAPI 加密（`Usque/chain-profiles/v1/{uuid}`）与 `catalog.json.lock` 原子写入；
  - 自动去重（可选覆盖更新），并提供「Usque 已导入配置管理」页面，支持批量测活并安全清理失效节点（自动保护当前选中项不被删除）。

---

## 界面预览

### GUI 主界面（筛选、测活、导出与批量导入）
![GUI 主界面](docs/gui_main.png)

### GUI 已导入配置管理（测活与清理失效节点）
![GUI 配置管理](docs/gui_usque.png)

### CLI 命令行界面
![CLI 命令行界面](docs/cli_preview.png)

---

## 环境要求

- **操作系统**：Windows 10 / 11（Usque 原生 DPAPI 加密导入需在 Windows 上运行；仅筛选/测活/导出 `.ovpn` 可跨平台运行）
- **Python**：Python 3.10+（仅使用标准库，无需 `pip install` 任何依赖）
- **Usque**：已安装 [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app) Windows 客户端

---

## 快速开始

### 1. 图形界面（推荐，无控制台黑框）

双击仓库根目录的任意启动脚本即可直接打开 GUI：

- `start_gui.bat`（推荐，静默调用 `pythonw` 启动）
- `start_gui.pyw`
- `启动VPNGate导入工具.bat`

或通过命令行启动：

```powershell
python vpngate_to_usque.py
```

### 2. 命令行批量模式

```powershell
# 查看当前 VPNGate 在线国家/地区统计
python vpngate_to_usque.py --list-countries

# 筛选日本、运行时间 <= 7 天、UDP 协议节点，并发 OpenVPN 握手测活，导入前 5 个到 Usque
python vpngate_to_usque.py -c 日本 --max-days 7 --proto udp --probe --limit 5 --import-usque

# 多地区筛选 + 导出 .ovpn 到指定目录 + 同步导入 Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 --proto udp --probe --export-dir .\exported_ovpn --import-usque

# 查看本机 Usque 已导入的链式配置
python vpngate_to_usque.py --list-usque

# 测活本机 Usque 已导入的所有 OpenVPN 配置并自动清理失效节点（自动跳过当前选中项）
python vpngate_to_usque.py --prune-dead
```

---

## 常用 CLI 参数

| 参数 | 说明 |
| --- | --- |
| `--gui` | 启动图形界面（无任何参数运行时也会自动启动 GUI） |
| `-c, --country` | 筛选国家/地区（逗号分隔，支持 `日本,美国` 或 `JP,US,Japan`） |
| `--max-days` / `--min-days` | 运行天数上限 / 下限（默认按运行天数升序排列） |
| `--proto` | 协议筛选：`udp`（默认）/ `tcp` / `both` |
| `--min-speed` / `--max-ping` | 最低带宽（Mbps）/ 最大官网 Ping（ms） |
| `--exclude-public` | 排除筑波大学公共中继（`public-vpn-*`） |
| `--probe` | 执行 OpenVPN 协议握手测活，仅保留可用节点 |
| `--probe-proxy` | 测活 SOCKS5 代理：`auto`（自动检测）/ `direct`（直连）/ `socks5://127.0.0.1:7890` |
| `--name-template` | 导入名称模板，默认 `{country} {ip}`（支持 `{country}`, `{country_short}`, `{ip}`, `{port}`, `{proto}`, `{days}`） |
| `--limit` | 最多导出/导入的节点数量（`0` 为不限制） |
| `--export-dir` | 批量导出 `.ovpn` 文件的目录 |
| `--import-usque` | 自动批量导入到本机 Usque 链式代理 |
| `--replace` | 若 Usque 已存在同端点/同名配置则覆盖更新（默认跳过重复） |
| `--list-usque` / `--prune-dead` | 列出 / 测活并清理 Usque 已导入的失效配置 |

---

## 其他客户端适配与合作开发意向

目前本项目原生支持将筛选与测活后的 VPNGate OpenVPN 配置直接导入 **Windows 版 Usque**，同时支持批量导出标准 `.ovpn` 文件供其他客户端手动使用。

本项目非常欢迎并期待与**其他 VPN / 代理客户端作者及开源社区开发者合作开发**，共同扩展更多客户端的一键导入与跨平台适配，包括但不限于：

- **Usque 多平台支持**：macOS（Keychain）、Linux（Secret Service）、Android 端批量同步导入
- **其他 OpenVPN / 代理客户端**：OpenVPN GUI、OpenVPN Connect、Tunnelblick、SoftEther、sing-box / Mihomo / Clash 生态、v2rayN、NekoRay / NekoBox 等客户端的配置转换与自动导入适配器
- **架构与插件化**：将抓取、筛选、协议测活与各客户端导入适配器解耦，支持插件式接入更多出口源与目标客户端

如果你是相关客户端的维护者或有兴趣共同推进多客户端适配，欢迎直接提交 **Issue** 交流合作意向，或发起 **Pull Request** 贡献代码！

---

## 免责声明

本项目仅供学习与网络技术研究交流使用，请遵守当地法律法规及 VPNGate / Usque 各自的使用条款。切勿通过公共免费中继节点传输敏感隐私或重要账户凭据。
