<div align="center">

# vpngate2usque

**零依赖 Python 工具，支持 VPNGate 筛选、OpenVPN 真实握手测活与 Usque 四平台导入**

<sub>双源补全 UDP 节点 · 真实 OpenVPN 握手测活 · 桌面加密存储 · Android 批量导入</sub>

<p>
  <strong>简体中文</strong>
  &nbsp;·&nbsp;
  <a href="./README.en.md">English</a>
  &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a>
  &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a>
</p>

<p>
  <a href="#核心特性">核心特性</a>
  &nbsp;·&nbsp;
  <a href="#工作原理">工作原理</a>
  &nbsp;·&nbsp;
  <a href="#usque-全平台客户端支持矩阵">Usque 全平台客户端支持矩阵</a>
  &nbsp;·&nbsp;
  <a href="#界面预览">界面预览</a>
  &nbsp;·&nbsp;
  <a href="#快速开始">快速开始</a>
  &nbsp;·&nbsp;
  <a href="#常用-cli-参数">CLI 参数</a>
  &nbsp;·&nbsp;
  <a href="#多客户端适配与合作开发">合作开发</a>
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

## 简介

`vpngate2usque` 是一个纯 Python 标准库（**零第三方依赖**）工具，用于从 [VPNGate](https://www.vpngate.net/) 批量抓取与筛选志愿节点、执行**真实 OpenVPN 协议控制包握手测活**、导出 IP 直连版 `.ovpn` 配置文件，支持桌面端加密导入及 Android 批量导入。

工具提供 **Tkinter 桌面图形界面**和**支持脚本自动化的 CLI**，均无需通过 pip 安装第三方包。桌面端支持在**冷色系暗色与浅色主题**之间一键切换，自动在本地保存偏好，并在 Windows 上通过 DWM 同步标题栏颜色。

---

## 核心特性

| 模块 | 核心能力 | 技术细节 |
| :--- | :--- | :--- |
| **抓取** | 同时解析 `vpngate.net/en/` 网页表格与 `/api/iphone/` CSV | 补全绝大多数仅在网页端展示的 **UDP** 节点端口，直接下载 **IP 地址版** `.ovpn`（非 DDNS 域名版） |
| **筛选** | 国家/地区、运行天数、协议、带宽、Ping、会话数、评分 | 支持 `日本,美国` / `JP,US` 多格式；默认按运行天数升序优先筛选更新鲜的住宅 IP；可选排除 `public-vpn-*` 公共中继 |
| **测活** | 并发发送 `P_CONTROL_HARD_RESET_CLIENT_V2` 并校验回复 | 核验 `P_CONTROL_HARD_RESET_SERVER_V2` 响应；支持直连与 SOCKS5（含 `UDP ASSOCIATE`，自动探测本机代理或 Usque `127.0.0.1:1080`） |
| **客户端** | 自动命名、去重覆盖、原子写入与失效节点批量清理 | 原生读取、写入与清理 · Android Batch Import |

---

## 工作原理

```mermaid
flowchart LR
    A["双源抓取<br/>HTML + CSV"] --> B["多维筛选<br/>地区 · 天数 · UDP"]
    B --> C["OpenVPN<br/>握手测活"]
    C --> D["导出 .ovpn"]
    C --> E["DPAPI / Keychain / Secret Service"]
    C --> F["Android Batch / ADB"]
```

---

## Usque 全平台客户端支持矩阵

| 客户端 | 密钥保护与默认位置 | 支持的操作 |
| :--- | :--- | :--- |
| **Windows** | DPAPI · `%LOCALAPPDATA%\Usque\chain-profiles\` | 原生读取、写入与清理 |
| **macOS** | Keychain `vault-key-v1` · `secure-vault-v1.sealed` · AES-256-GCM `USQUE-MACOS-CHAIN` · `~/Library/Application Support/Usque/chain-profiles/` | 原生读取、写入与清理 |
| **Linux** | Secret Service (`libsecret`) · AES-256-GCM `USQUE-LINUX-CHAIN` · `~/.local/share/usque/chain-profiles/` · `~/.config/usque/config.json` | 原生读取、写入与清理 |
| **Android / Android TV** | AndroidKeyStore · ADB → `/sdcard/Download/Usque_VPNGate/` | 经 Usque 校验与清理的 `.ovpn` 目录或 ZIP。可用 `adb push` 传到设备，再在 Usque 中选择批量导入。 |

AndroidKeyStore 密钥受设备保护，无法在设备外生成可用的加密存储。桌面加密操作须在对应系统中以本机用户运行。

---

## 界面预览

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>冷色暗色 · 节点发现与导入</strong><br>
      <img src="./docs/gui_main.png" alt="冷色暗色 · 节点发现与导入" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>清爽浅色 · 节点发现与导入</strong><br>
      <img src="./docs/gui_light.png" alt="清爽浅色 · 节点发现与导入" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Usque 配置管理</strong><br>
      <img src="./docs/gui_usque.png" alt="Usque 配置管理" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Android / Android TV 批量导入与 ADB</strong><br>
      <img src="./docs/gui_android.png" alt="Android / Android TV 批量导入与 ADB" width="100%">
    </td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="CLI 命令行界面" width="88%">
  <br>
  <sub>CLI 演示使用模拟数据，展示筛选、测活、桌面导入和 Android ZIP 导出。</sub>
</p>

---

## 环境要求

| 组件 | 要求 | 说明 |
| :--- | :--- | :--- |
| **操作系统** | Windows、macOS、Linux | 桌面原生加密操作需要对应系统的密钥服务。Android 推送需要 Android Platform Tools 和已授权的设备。 |
| **Python** | Python `3.10+` | 仅使用 Python 标准库，无需 `pip install` 任何第三方包 |
| **客户端** | [Usque](https://github.com/GeorgeXie2333/usque-app) | 本机存储或 Android 批量导入需要对应的 Usque 客户端。 |

---

## 快速开始

### 方式一：桌面图形界面（推荐，无控制台黑框）

克隆或下载仓库后，直接双击根目录任一启动脚本即可：

- `start_gui.bat`（推荐，静默调用 `pythonw` 启动）
- `start_gui.pyw`
- `启动VPNGate导入工具.bat`

或从终端无参启动：

```powershell
python vpngate_to_usque.py
```

### 方式二：命令行批量模式

```powershell
# 查看支持的客户端与 ADB 设备
python vpngate_to_usque.py --list-clients
python vpngate_to_usque.py --list-adb

# 查看当前 VPNGate 在线国家/地区统计
python vpngate_to_usque.py --list-countries

# 使用预设并导入到本机 Usque
python vpngate_to_usque.py --target auto --preset jp_fresh_udp --probe --limit 5 --import-usque

# 多地区筛选 + 导出 .ovpn 到指定目录 + 同步导入 Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# 查看本机 Usque 已导入的链式配置
python vpngate_to_usque.py --list-usque

# 测活本机 Usque 已导入的所有 OpenVPN 配置并自动清理失效节点（自动跳过当前选中项）
python vpngate_to_usque.py --prune-dead

# 导出 Android 批量包或推送到设备
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-dir ./usque_android
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-zip ./usque_android.zip
python vpngate_to_usque.py --target android --preset jp_fresh_udp --adb-push
```

---

## 常用 CLI 参数

| 参数 | 说明 | 默认值 / 示例 |
| :--- | :--- | :--- |
| `--gui` | 启动图形界面 | 无参启动默认开启 |
| `--target` | 选择客户端，自动识别本机桌面系统 | `auto` / `windows` / `macos` / `linux` / `android` |
| `--preset` | 筛选预设，显式参数优先。可用 `--no-exclude-public` 保留公共中继 | `jp_fresh_udp` / `fast_asia_us` / `residential_udp` / `all_reset` |
| `--list-clients` | 查看客户端及默认路径 | `--list-clients` |
| `--usque-dir`<br>`--usque-config` | 覆盖数据目录或单独指定 `config.json` | `--usque-config ~/.config/usque/config.json` |
| `--export-android-dir`<br>`--export-android-zip` | 导出经过校验和清理的 Android 目录或 ZIP | `--export-android-zip ./usque_android.zip` |
| `--list-adb` | 查看已连接的设备 | `--list-adb` |
| `--adb-push` | 推送到手机或电视。显式指定的导出目录不能含旧 `.ovpn` | `--adb-push` |
| `--adb-serial`<br>`--adb-remote-dir` | 指定设备序列号和设备端目录 | `/sdcard/Download/Usque_VPNGate` |
| `-c, --country` | 筛选国家/地区（逗号分隔，支持中英文及 ISO 代码） | `日本,美国` / `JP,US` |
| `--max-days`<br>`--min-days` | 运行天数上限 / 下限（默认按运行天数升序排列） | `--max-days 7` |
| `--proto` | 协议筛选：`udp` / `tcp` / `both` | `udp` |
| `--min-speed`<br>`--max-ping` | 最低带宽（Mbps）/ 最大官网 Ping（ms） | `--min-speed 50` |
| `--exclude-public` | 排除筑波大学公共中继（`public-vpn-*`） | 关闭 |
| `--probe` | 执行真实 OpenVPN 协议握手测活，仅保留可用节点 | 关闭 |
| `--probe-proxy` | 测活 SOCKS5 代理：`auto` / `direct` / 自定义地址 | `socks5://127.0.0.1:7890` |
| `--name-template` | 导入名称模板（支持 `{country}`, `{country_short}`, `{ip}`, `{port}`, `{proto}`, `{days}`） | `{country} {ip}` |
| `--limit` | 最多导出/导入的节点数量（`0` 为不限制） | `0` |
| `--export-dir` | 批量导出 `.ovpn` 文件的目标目录 | `.\exported_ovpn` |
| `--import-usque` | 加密导入桌面 Usque 配置 | 关闭 |
| `--replace` | 若 Usque 已存在同端点/同名配置则覆盖更新 | 默认跳过重复 |
| `--list-usque`<br>`--prune-dead` | 列出 / 测活并清理 Usque 已导入的失效配置 | 按需调用 |

---

<details>
<summary><strong>查看项目目录结构</strong></summary>

```text
vpngate2usque/
├── vpngate_to_usque.py         # 统一 CLI / GUI 入口
├── start_gui.bat               # Windows 静默启动脚本（无黑框）
├── start_gui.pyw               # Pythonw 图形启动入口
├── 启动VPNGate导入工具.bat       # 中文快捷启动脚本
├── vpngate_usque/
│   ├── vpngate.py              # 网页表格 + CSV 双源抓取与筛选
│   ├── probe.py                # 并发 OpenVPN 握手测活与 SOCKS5 UDP ASSOCIATE
│   ├── usque_store.py
│   ├── crypto_gcm.py
│   ├── usque_clients.py
│   ├── cli.py                  # 命令行参数解析与批处理逻辑
│   └── gui.py                  # 冷色系暗色与浅色双主题 Tkinter 界面及 Usque 配置管理
├── docs/                       # GUI 与 CLI 界面预览截图
├── tests/
│   ├── test_usque_clients.py   # 四平台加密存储、AES-GCM 与 ADB 导出测试
│   ├── test_vpngate_probe.py   # 双源抓取、预设筛选与 OpenVPN 握手测活测试
│   ├── test_gui_smoke.py       # Tkinter 界面与多视图冒烟测试
│   └── test_cli_security.py    # CLI 流程与全仓库安全/隐私自动化自检
└── LICENSE                     # MIT License
```

</details>

---

## 多客户端适配与合作开发

支持桌面端加密导入及 Android 批量导入。

欢迎并期待与**其他 VPN / 代理客户端作者及开源社区开发者合作**，共同扩展跨平台与多客户端一键导入能力：

- **其他 OpenVPN / 代理客户端**：OpenVPN GUI、OpenVPN Connect、Tunnelblick、SoftEther、sing-box / Mihomo / Clash 生态、v2rayN、NekoRay / NekoBox 等配置转换与自动导入适配器
- **插件化架构演进**：将抓取、筛选、协议测活与目标客户端导入器进一步解耦，支持插件式接入更多出口源与目标客户端

如果你是相关客户端维护者或有兴趣共同推进适配，欢迎提交 **Issue** 交流合作意向，或直接发起 **Pull Request**。

---

## 免责声明与协议

> [!WARNING]
> 本项目仅供学习与网络技术研究交流使用，请严格遵守当地法律法规以及 VPNGate、Usque 各自的使用条款。**切勿通过公共免费志愿中继节点传输敏感隐私数据或重要账户凭据。**

本项目基于 [MIT License](./LICENSE) 开源发布。
