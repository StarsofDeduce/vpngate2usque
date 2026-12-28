<div align="center">

# vpngate2usque

**VPNGate の絞り込み、OpenVPN ハンドシェイク検証、Usque 4 クライアントへのインポートに対応する依存関係ゼロの Python ツール**

<sub>二重取得による UDP 補完 · OpenVPN 実ハンドシェイク検証 · デスクトップ暗号化ストア · Android 一括インポート</sub>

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
  <a href="#usque-対応クライアント一覧">Usque 対応クライアント一覧</a>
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
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-0078D6?style=flat-square" alt="Windows, macOS, Linux, Android">
  <img src="https://img.shields.io/badge/Mode-GUI%20%2B%20CLI-2782d5?style=flat-square" alt="GUI and CLI">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square" alt="MIT License"></a>
</p>

</div>

---

## 概要

Python 標準ライブラリだけで [VPNGate](https://www.vpngate.net/) のボランティア中継を絞り込み、OpenVPN ハンドシェイクで検証し、IP アドレス版 `.ovpn` を出力します。デスクトップ版の暗号化インポートと Android 版の一括インポートに対応します。

**Tkinter デスクトップ GUI** と **自動化向け CLI** は、どちらも pip で外部パッケージを追加する必要がありません。GUI は**クールダーク＆ライト両対応**で、ワンクリックでテーマを切り替えられます。選択したテーマは端末に自動保存され、Windows では DWM を通じてタイトルバーの色もテーマに合わせて変わります。

---

## 主な機能

| モジュール | 機能 | 技術ポイント |
| :--- | :--- | :--- |
| **二重ソース完全取得** | `vpngate.net/en/` の HTML 表と `/api/iphone/` CSV を併用解析 | CSV API に載らない多数の **UDP** ポート情報を補完し、DDNS ではなく **IP アドレス版** `.ovpn` を取得 |
| **多軸フィルタ＆並び替え** | 国/地域、稼働日数、プロトコル、帯域、Ping、セッション数、スコア | ISO コード・英語・中国語表記（`JP,US` / `Japan` / `日本,美国`）対応；既定で稼働日数が短い新鮮な住宅 IP を優先；`public-vpn-*` 除外可 |
| **実 OpenVPN 死活検証** | `P_CONTROL_HARD_RESET_CLIENT_V2` を並列送信し応答を検証 | `P_CONTROL_HARD_RESET_SERVER_V2` を厳密確認；直結または SOCKS5 プロキシ経由（`UDP ASSOCIATE` 対応・ローカル／Usque `127.0.0.1:1080` 自動検出） |
| **Usque クライアント** | 命名テンプレート、重複回避・上書き、原子的保存、無効ノード整理 | ネイティブの読み取り・書き込み・削除 · Android Batch Import |

---

## 動作フロー

```mermaid
flowchart LR
    A["二重取得<br/>HTML + CSV"] --> B["条件抽出<br/>国 · 日数 · UDP"]
    B --> C["OpenVPN<br/>死活検証"]
    C --> D[".ovpn 出力"]
    C --> E["DPAPI / Keychain / Secret Service"]
    C --> F["Android Batch / ADB"]
```

---

## Usque 対応クライアント一覧

| クライアント | 鍵の保護と既定の保存先 | 対応操作 |
| :--- | :--- | :--- |
| **Windows** | DPAPI · `%LOCALAPPDATA%\Usque\chain-profiles\` | ネイティブの読み取り・書き込み・削除 |
| **macOS** | Keychain `vault-key-v1` · `secure-vault-v1.sealed` · AES-256-GCM `USQUE-MACOS-CHAIN` · `~/Library/Application Support/Usque/chain-profiles/` | ネイティブの読み取り・書き込み・削除 |
| **Linux** | Secret Service (`libsecret`) · AES-256-GCM `USQUE-LINUX-CHAIN` · `~/.local/share/usque/chain-profiles/` · `~/.config/usque/config.json` | ネイティブの読み取り・書き込み・削除 |
| **Android / Android TV** | AndroidKeyStore · ADB → `/sdcard/Download/Usque_VPNGate/` | Usque のルールで検証・サニタイズした `.ovpn` フォルダーまたは ZIP。`adb push` で転送後、Usque で一括インポートを選びます。 |

鍵は AndroidKeyStore により端末上で保護されるため、端末外で利用可能な暗号化ストアは作成できません。デスクトップでは対応 OS のローカルアカウントで実行してください。

---

## 画面プレビュー

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>クールダーク · 中継サーバーの検索とインポート</strong><br>
      <img src="./docs/gui_main.png" alt="クールダーク · 中継サーバーの検索とインポート" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>クリスプライト · 中継サーバーの検索とインポート</strong><br>
      <img src="./docs/gui_light.png" alt="クリスプライト · 中継サーバーの検索とインポート" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Usque プロファイル管理</strong><br>
      <img src="./docs/gui_usque.png" alt="Usque プロファイル管理" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Android / Android TV の一括インポートと ADB</strong><br>
      <img src="./docs/gui_android.png" alt="Android / Android TV の一括インポートと ADB" width="100%">
    </td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="CLI 実行画面" width="88%">
  <br>
  <sub>架空データによる CLI 例。絞り込み、検証、デスクトップへのインポート、Android ZIP 出力。</sub>
</p>

---

## 動作要件

| 項目 | 要件 | 備考 |
| :--- | :--- | :--- |
| **OS** | Windows、macOS、Linux | デスクトップ版では OS の鍵サービスが必要です。Android への転送には Android Platform Tools と承認済みの端末が必要です。 |
| **Python** | Python `3.10+` | 標準ライブラリのみ使用（`pip install` 不要） |
| **Usque クライアント** | [Usque](https://github.com/GeorgeXie2333/usque-app) | デスクトップストア操作または Android の一括インポートには対応する Usque が必要です。 |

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
# 対応クライアントと ADB 端末を表示
python vpngate_to_usque.py --list-clients
python vpngate_to_usque.py --list-adb

# 現在オンラインの国・地域別ノード統計を表示
python vpngate_to_usque.py --list-countries

# プリセットを適用してローカルの Usque にインポート
python vpngate_to_usque.py --target auto --preset jp_fresh_udp --probe --limit 5 --import-usque

# 複数地域抽出 + .ovpn 一括書き出し + Usque 同期インポート
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# ローカル Usque に登録済みのチェーンプロファイル一覧を表示
python vpngate_to_usque.py --list-usque

# Usque 登録済み OpenVPN 設定をすべて再検証し無効ノードを削除（現在選択中は自動保護）
python vpngate_to_usque.py --prune-dead

# Android バンドルを出力または端末に転送
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-dir ./usque_android
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-zip ./usque_android.zip
python vpngate_to_usque.py --target android --preset jp_fresh_udp --adb-push
```

---

## 主な CLI オプション

| オプション | 説明 | 既定値 / 例 |
| :--- | :--- | :--- |
| `--gui` | デスクトップ GUI を起動 | 引数なし起動時の既定動作 |
| `--target` | 対象クライアントを選択。auto はデスクトップ OS を自動検出 | `auto` / `windows` / `macos` / `linux` / `android` |
| `--preset` | 絞り込みプリセット。明示した引数を優先。公開リレーを残すには `--no-exclude-public` | `jp_fresh_udp` / `fast_asia_us` / `residential_udp` / `all_reset` |
| `--list-clients` | クライアントと既定パスを表示 | `--list-clients` |
| `--usque-dir`<br>`--usque-config` | データディレクトリや別の `config.json` を指定 | `--usque-config ~/.config/usque/config.json` |
| `--export-android-dir`<br>`--export-android-zip` | 検証・サニタイズ済み Android フォルダーまたは ZIP を出力 | `--export-android-zip ./usque_android.zip` |
| `--list-adb` | 接続済み端末を表示 | `--list-adb` |
| `--adb-push` | スマートフォンや TV に転送。指定フォルダーに既存の `.ovpn` がないこと | `--adb-push` |
| `--adb-serial`<br>`--adb-remote-dir` | 端末のシリアルと転送先を指定 | `/sdcard/Download/Usque_VPNGate` |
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
| `--import-usque` | 暗号化してデスクトップ版 Usque にインポート | オフ |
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
│   ├── usque_store.py
│   ├── crypto_gcm.py
│   ├── usque_clients.py
│   ├── cli.py                  # CLI 引数解析と一括処理
│   └── gui.py                  # クールダーク＆ライト対応の Tkinter GUI と Usque プロファイル管理
├── docs/                       # GUI / CLI スクリーンショット
├── tests/
│   ├── test_usque_clients.py   # 4 プラットフォーム暗号化ストア・AES-GCM・ADB テスト
│   ├── test_vpngate_probe.py   # デュアルソース取得・プリセット・ハンドシェイクテスト
│   ├── test_gui_smoke.py       # Tkinter GUI のスモークテスト
│   └── test_cli_security.py    # CLI フローおよびリポジトリ安全・プライバシー監査
└── LICENSE                     # MIT License
```

</details>

---

## マルチクライアント対応と開発協力

デスクトップ版の暗号化インポートと Android 版の一括インポートに対応します。

**他の VPN / プロキシクライアント開発者やコミュニティ貢献者との協業**を歓迎しています：

- **他クライアント向けアダプター**：OpenVPN GUI、OpenVPN Connect、Tunnelblick、SoftEther、sing-box / Mihomo / Clash 系、v2rayN、NekoRay / NekoBox 等への設定変換と自動インポート
- **プラグイン指向アーキテクチャ**：ノード取得・プロトコル検証・各クライアント向けインポーターのさらなる疎結合化

ご関心のある方は、ぜひ **Issue** または **Pull Request** からお気軽にご提案ください。

---

## 免責事項とライセンス

> [!WARNING]
> 本プロジェクトは学習およびネットワーク技術研究のみを目的としています。現地の法令および VPNGate・Usque の利用規約を遵守してください。**公開ボランティア中継ノード経由で機密情報や重要な認証情報を送信しないでください。**

本プロジェクトは [MIT License](./LICENSE) の下で公開されています。
