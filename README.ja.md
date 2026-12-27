<div align="center">

# vpngate2usque

**ゼロ依存 Python 製 VPNGate ノード抽出・OpenVPN 実ハンドシェイク死活検証・Windows Usque ネイティブ暗号化インポートツール**

<sub>HTML＋CSV 二重取得で UDP 補完 · 実 OpenVPN 制御パケット検証 · Windows DPAPI ネイティブ書き込み · ダーク GUI＋一括 CLI</sub>

<p>
  <a href="./README.md">简体中文</a>
  &nbsp;·&nbsp;
  <a href="./README.en.md">English</a>
  &nbsp;·&nbsp;
  <strong>日本語</strong>
  &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a>
</p>

<p>
  <a href="#主な機能">主な機能</a>
  &nbsp;·&nbsp;
  <a href="#動作フロー">動作フロー</a>
  &nbsp;·&nbsp;
  <a href="#画面プレビュー">画面プレビュー</a>
  &nbsp;·&nbsp;
  <a href="#クイックスタート">クイックスタート</a>
  &nbsp;·&nbsp;
  <a href="#主な-cli-オプション">CLI オプション</a>
  &nbsp;·&nbsp;
  <a href="#マルチクライアント対応と開発協力">開発協力</a>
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

## 概要

`vpngate2usque` は Python 標準ライブラリのみ（**外部依存ゼロ**）で構成されたツールです。[VPNGate](https://www.vpngate.net/) からボランティア中継ノードを一括抽出・条件絞り込みし、**実際の OpenVPN ハンドシェイク制御パケットによる死活検証**、IP 直指定版 `.ovpn` の一括書き出し、さらに **Windows DPAPI によるネイティブ暗号化でローカルの [Usque](https://github.com/GeorgeXie2333/usque-app) チェーンプロキシ設定へ一括インポート**できます。

**ダークテーマ対応デスクトップ GUI（Tkinter）** と **自動化向け CLI** の両方を標準搭載しています。

---

## 主な機能

| モジュール | 機能 | 技術ポイント |
| :--- | :--- | :--- |
| **二重ソース完全取得** | `vpngate.net/en/` の HTML 表と `/api/iphone/` CSV を併用解析 | CSV API に載らない多数の **UDP** ポート情報を補完し、DDNS ではなく **IP アドレス版** `.ovpn` を取得 |
| **多軸フィルタ＆並び替え** | 国/地域、稼働日数、プロトコル、帯域、Ping、セッション数、スコア | ISO コード・英語・中国語表記（`JP,US` / `Japan` / `日本,美国`）対応；既定で稼働日数が短い新鮮な住宅 IP を優先；`public-vpn-*` 除外可 |
| **実 OpenVPN 死活検証** | `P_CONTROL_HARD_RESET_CLIENT_V2` を並列送信し応答を検証 | `P_CONTROL_HARD_RESET_SERVER_V2` を厳密確認；直結または SOCKS5 プロキシ経由（`UDP ASSOCIATE` 対応・ローカル／Usque `127.0.0.1:1080` 自動検出） |
| **Usque ネイティブ管理** | 命名テンプレート、重複回避・上書き、原子的保存、無効ノード整理 | Usque OpenVPN 許可ディレクティブ、Record v3、Windows DPAPI（`Usque/chain-profiles/v1/{uuid}`）と `catalog.json.lock` に完全準拠；選択中設定を自動保護 |

---

## 動作フロー

```mermaid
flowchart LR
    A["二重取得<br/>HTML + CSV"] --> B["条件抽出<br/>国 · 日数 · UDP"]
    B --> C["OpenVPN<br/>死活検証"]
    C --> D[".ovpn 出力"]
    C --> E["DPAPI 登録<br/>Usque"]
```

---

## 画面プレビュー

<table>
  <tr>
    <td align="center"><strong>GUI メイン画面 · 抽出・死活検証・出力・一括登録</strong></td>
    <td align="center"><strong>GUI 登録済み管理 · 再検証と無効ノード削除</strong></td>
  </tr>
  <tr>
    <td><img src="./docs/gui_main.png" alt="GUI メイン画面"></td>
    <td><img src="./docs/gui_usque.png" alt="GUI 登録済み管理画面"></td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="CLI 実行画面" width="88%">
  <br>
  <sub>CLI 一括抽出・並列ハンドシェイク検証・Usque インポート実行例</sub>
</p>

---

## 動作要件

| 項目 | 要件 | 備考 |
| :--- | :--- | :--- |
| **OS** | Windows 10 / 11 | Usque への DPAPI 暗号化インポートには Windows が必須；抽出・検証・`.ovpn` 書き出しはクロスプラットフォーム動作 |
| **Python** | Python `3.10+` | 標準ライブラリのみ使用（`pip install` 不要） |
| **対象クライアント** | [Usque Windows クライアント](https://github.com/GeorgeXie2333/usque-app) | `--import-usque` / `--list-usque` / `--prune-dead` 利用時のみ必要 |

---

## クイックスタート

### 方法 1：デスクトップ GUI（推奨・コンソール非表示）

リポジトリ直下のいずれかのランチャーをダブルクリックしてください：

- `start_gui.bat`（推奨：`pythonw` でバックグラウンド起動）
- `start_gui.pyw`
- `启动VPNGate导入工具.bat`

またはターミナルから引数なしで起動します：

```powershell
python vpngate_to_usque.py
```

### 方法 2：CLI 一括実行モード

```powershell
# 現在オンラインの国・地域別ノード統計を表示
python vpngate_to_usque.py --list-countries

# 日本・稼働 7 日以下・UDP ノードを抽出し、OpenVPN 検証後に上位 5 件を Usque へインポート
python vpngate_to_usque.py -c JP --max-days 7 --proto udp --probe --limit 5 --import-usque

# 複数地域抽出 + .ovpn 一括書き出し + Usque 同期インポート
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# ローカル Usque に登録済みのチェーンプロファイル一覧を表示
python vpngate_to_usque.py --list-usque

# Usque 登録済み OpenVPN 設定をすべて再検証し無効ノードを削除（現在選択中は自動保護）
python vpngate_to_usque.py --prune-dead
```

---

## 主な CLI オプション

| オプション | 説明 | 既定値 / 例 |
| :--- | :--- | :--- |
| `--gui` | デスクトップ GUI を起動 | 引数なし起動時の既定動作 |
| `-c, --country` | 国/地域フィルタ（カンマ区切り・ISO/英語/中国語対応） | `JP,US` / `Japan,United States` |
| `--max-days`<br>`--min-days` | 稼働日数の上限 / 下限（既定で稼働日数の昇順） | `--max-days 7` |
| `--proto` | プロトコル絞り込み：`udp` / `tcp` / `both` | `udp` |
| `--min-speed`<br>`--max-ping` | 最低帯域（Mbps）/ 最大公式 Ping（ms） | `--min-speed 50` |
| `--exclude-public` | 筑波大学公開リレー（`public-vpn-*`）を除外 | オフ |
| `--probe` | OpenVPN 実ハンドシェイク検証を実行し到達可能ノードのみ保持 | オフ |
| `--probe-proxy` | 検証用 SOCKS5 プロキシ：`auto` / `direct` / 任意 URL | `socks5://127.0.0.1:7890` |
| `--name-template` | 登録名テンプレート（`{country}`, `{country_short}`, `{ip}`, `{port}`, `{proto}`, `{days}`） | `{country} {ip}` |
| `--limit` | 出力・インポート上限件数（`0` で無制限） | `0` |
| `--export-dir` | `.ovpn` ファイル一括出力先ディレクトリ | `.\exported_ovpn` |
| `--import-usque` | ローカル Usque チェーン設定へ一括暗号化インポート | オフ |
| `--replace` | 同一エンドポイント/同名プロファイルが既存の場合に上書き | 既定は重複スキップ |
| `--list-usque`<br>`--prune-dead` | Usque 登録済み設定の一覧表示 / 死活検証と無効削除 | 必要時に指定 |

---

<details>
<summary><strong>プロジェクト構成を見る</strong></summary>

```text
vpngate2usque/
├── vpngate_to_usque.py         # CLI / GUI 統合エントリーポイント
├── start_gui.bat               # Windows サイレント起動スクリプト（pythonw）
├── start_gui.pyw               # Pythonw GUI 起動スクリプト
├── 启动VPNGate导入工具.bat       # 中国語ランチャー
├── vpngate_usque/
│   ├── vpngate.py              # HTML + CSV 二重取得＆フィルタ処理
│   ├── probe.py                # 並列 OpenVPN ハンドシェイク検証＆SOCKS5 UDP ASSOCIATE
│   ├── usque_store.py          # Record v3・Windows DPAPI 暗号化・ロック管理
│   ├── cli.py                  # CLI 引数解析と一括処理
│   └── gui.py                  # ダーク Tkinter GUI と Usque 設定管理タブ
├── docs/                       # GUI / CLI スクリーンショット
└── LICENSE                     # MIT License
```

</details>

---

## マルチクライアント対応と開発協力

現在 `vpngate2usque` は **Windows 版 Usque** へのネイティブ暗号化インポートと、他クライアント向けの標準 `.ovpn` 一括書き出しに対応しています。

**他の VPN / プロキシクライアント開発者やコミュニティ貢献者との協業**を歓迎しています：

- **Usque マルチプラットフォーム対応**：macOS（Keychain）、Linux（Secret Service）、Android 向け一括インポート
- **他クライアント向けアダプター**：OpenVPN GUI、OpenVPN Connect、Tunnelblick、SoftEther、sing-box / Mihomo / Clash 系、v2rayN、NekoRay / NekoBox 等への設定変換と自動インポート
- **プラグイン指向アーキテクチャ**：ノード取得・プロトコル検証・各クライアント向けインポーターのさらなる疎結合化

ご関心のある方は、ぜひ **Issue** または **Pull Request** からお気軽にご提案ください。

---

## 免責事項とライセンス

> [!WARNING]
> 本プロジェクトは学習およびネットワーク技術研究のみを目的としています。現地の法令および VPNGate・Usque の利用規約を遵守してください。**公開ボランティア中継ノード経由で機密情報や重要な認証情報を送信しないでください。**

本プロジェクトは [MIT License](./LICENSE) の下で公開されています。
