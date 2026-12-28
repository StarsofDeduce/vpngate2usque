<div align="center">

# vpngate2usque

**Outil Python sans dépendance pour filtrer VPNGate, sonder OpenVPN et importer dans les quatre clients Usque**

<sub>Collecte double source · Poignée de main OpenVPN · Stockage chiffré sur ordinateur · Importation par lots sur Android</sub>

<p>
  <a href="./README.md">简体中文</a>
  &nbsp;·&nbsp;
  <a href="./README.en.md">English</a>
  &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a>
  &nbsp;·&nbsp;
  <strong>Français</strong>
</p>

<p>
  <a href="#fonctionnalités-clés">Fonctionnalités</a>
  &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a>
  &nbsp;·&nbsp;
  <a href="#matrice-des-clients-usque-pris-en-charge">Matrice des clients Usque pris en charge</a>
  &nbsp;·&nbsp;
  <a href="#aperçu">Aperçu</a>
  &nbsp;·&nbsp;
  <a href="#démarrage-rapide">Démarrage rapide</a>
  &nbsp;·&nbsp;
  <a href="#options-cli">Options CLI</a>
  &nbsp;·&nbsp;
  <a href="#collaboration-multi-clients">Collaboration</a>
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

## Présentation

`vpngate2usque` est un utilitaire purement écrit avec la bibliothèque standard Python (**zéro dépendance externe**) permettant de filtrer par lots les relais volontaires [VPNGate](https://www.vpngate.net/), d'exécuter une **véritable sonde de poignée de main OpenVPN**, d'exporter des fichiers `.ovpn` basés sur l'adresse IP. L’outil prend en charge l’importation chiffrée sur ordinateur et l’importation par lots sur Android.

L’**interface graphique Tkinter** et la **ligne de commande (CLI)** utilisable dans les scripts ne nécessitent aucun paquet tiers à installer avec pip. Passez en un clic du **thème sombre** au **thème clair**, tous deux aux tons froids. L’application enregistre automatiquement votre choix en local. Sous Windows, elle utilise DWM pour adapter la couleur de la barre de titre au thème choisi.

---

## Fonctionnalités clés

| Module | Capacités | Détails techniques |
| :--- | :--- | :--- |
| **Collecte double source** | Analyse conjointe du tableau HTML `vpngate.net/en/` et du flux CSV `/api/iphone/` | Restaure la majorité des ports **UDP** absents de l'API CSV et télécharge des profils `.ovpn` par **adresse IP** (sans nom DDNS) |
| **Filtrage & tri multicritères** | Pays/région, durée de fonctionnement, protocole, débit, latence, sessions, score | Accepte codes ISO, noms anglais ou chinois (`JP,US`, `Japan`, `日本,美国`) ; tri croissant par uptime par défaut pour privilégier les IP résidentielles récentes ; exclusion optionnelle de `public-vpn-*` |
| **Sonde réelle OpenVPN** | Envoi concurrent de `P_CONTROL_HARD_RESET_CLIENT_V2` | Vérifie la réponse `P_CONTROL_HARD_RESET_SERVER_V2` en direct ou via proxy SOCKS5 (`UDP ASSOCIATE` inclus, détection auto du proxy local ou d'Usque `127.0.0.1:1080`) |
| **Clients Usque** | Nommage personnalisé, déduplication, écriture atomique & nettoyage des nœuds morts | Lecture, écriture et nettoyage natifs · Android Batch Import |

---

## Architecture

```mermaid
flowchart LR
    A["Collecte<br/>HTML + CSV"] --> B["Filtrage<br/>Pays · Jours · UDP"]
    B --> C["Sonde<br/>OpenVPN"]
    C --> D["Export .ovpn"]
    C --> E["DPAPI / Keychain / Secret Service"]
    C --> F["Android Batch / ADB"]
```

---

## Matrice des clients Usque pris en charge

| Client | Protection des clés et emplacement par défaut | Opérations prises en charge |
| :--- | :--- | :--- |
| **Windows** | DPAPI · `%LOCALAPPDATA%\Usque\chain-profiles\` | Lecture, écriture et nettoyage natifs |
| **macOS** | Keychain `vault-key-v1` · `secure-vault-v1.sealed` · AES-256-GCM `USQUE-MACOS-CHAIN` · `~/Library/Application Support/Usque/chain-profiles/` | Lecture, écriture et nettoyage natifs |
| **Linux** | Secret Service (`libsecret`) · AES-256-GCM `USQUE-LINUX-CHAIN` · `~/.local/share/usque/chain-profiles/` · `~/.config/usque/config.json` | Lecture, écriture et nettoyage natifs |
| **Android / Android TV** | AndroidKeyStore · ADB → `/sdcard/Download/Usque_VPNGate/` | Dossier ou ZIP de fichiers `.ovpn` validés et assainis selon les règles d’Usque. Après transfert par `adb push`, choisissez l’importation par lots dans Usque. |

AndroidKeyStore protège les clés sur l’appareil. Il est impossible de créer hors appareil un stockage chiffré utilisable. Sur ordinateur, utilisez le système correspondant et le compte local.

---

## Aperçu

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Thème sombre · Découverte et importation</strong><br>
      <img src="./docs/gui_main.png" alt="Thème sombre · Découverte et importation" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Thème clair · Découverte et importation</strong><br>
      <img src="./docs/gui_light.png" alt="Thème clair · Découverte et importation" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Gestionnaire de profils Usque</strong><br>
      <img src="./docs/gui_usque.png" alt="Gestionnaire de profils Usque" width="100%">
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Android / Android TV · Importation par lots et ADB</strong><br>
      <img src="./docs/gui_android.png" alt="Android / Android TV · Importation par lots et ADB" width="100%">
    </td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="Aperçu CLI" width="88%">
  <br>
  <sub>Exemple CLI fictif présentant le filtrage, la sonde, l’importation sur ordinateur et l’export ZIP Android.</sub>
</p>

---

## Prérequis

| Composant | Requis | Remarques |
| :--- | :--- | :--- |
| **Système** | Windows, macOS, Linux | Les opérations sur le stockage local nécessitent le service de clés du système. Le transfert Android requiert Android Platform Tools et un appareil autorisé. |
| **Python** | Python `3.10+` | Bibliothèque standard uniquement — aucun `pip install` nécessaire |
| **Clients Usque** | [Usque](https://github.com/GeorgeXie2333/usque-app) | Le client correspondant est nécessaire pour le stockage natif ou l’importation par lots Android. |

---

## Démarrage rapide

### Option 1 : Interface graphique (recommandé, sans fenêtre console)

Double-cliquez sur l'un des lanceurs à la racine du dépôt :

- `start_gui.bat` (recommandé — lancement silencieux via `pythonw`)
- `start_gui.pyw`
- `启动VPNGate导入工具.bat`

Ou depuis un terminal sans argument :

```powershell
python vpngate_to_usque.py
```

### Option 2 : Mode CLI par lots

```powershell
# Lister les clients et les appareils ADB
python vpngate_to_usque.py --list-clients
python vpngate_to_usque.py --list-adb

# Afficher les statistiques des pays/régions en ligne sur VPNGate
python vpngate_to_usque.py --list-countries

# Appliquer un préréglage et importer dans Usque local
python vpngate_to_usque.py --target auto --preset jp_fresh_udp --probe --limit 5 --import-usque

# Filtrage multi-régions + export .ovpn + import dans Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# Lister les profils de chaîne déjà importés dans Usque
python vpngate_to_usque.py --list-usque

# Sonder tous les profils OpenVPN importés dans Usque et supprimer ceux injoignables (profil actif protégé)
python vpngate_to_usque.py --prune-dead

# Exporter un lot Android ou le transférer vers un appareil
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-dir ./usque_android
python vpngate_to_usque.py --target android --preset jp_fresh_udp --export-android-zip ./usque_android.zip
python vpngate_to_usque.py --target android --preset jp_fresh_udp --adb-push
```

---

## Options CLI

| Option | Description | Défaut / Exemple |
| :--- | :--- | :--- |
| `--gui` | Lancer l'interface graphique | Comportement par défaut sans argument |
| `--target` | Choisir le client. Auto détecte le système de l’ordinateur | `auto` / `windows` / `macos` / `linux` / `android` |
| `--preset` | Appliquer un préréglage. Les options explicites priment. `--no-exclude-public` conserve les relais publics | `jp_fresh_udp` / `fast_asia_us` / `residential_udp` / `all_reset` |
| `--list-clients` | Lister les clients et les chemins par défaut | `--list-clients` |
| `--usque-dir`<br>`--usque-config` | Définir le dossier de données ou un `config.json` distinct | `--usque-config ~/.config/usque/config.json` |
| `--export-android-dir`<br>`--export-android-zip` | Exporter un dossier ou un ZIP Android validé et assaini | `--export-android-zip ./usque_android.zip` |
| `--list-adb` | Lister les appareils connectés | `--list-adb` |
| `--adb-push` | Transférer vers un téléphone ou un téléviseur. Le dossier spécifié doit être exempt d’anciens `.ovpn` | `--adb-push` |
| `--adb-serial`<br>`--adb-remote-dir` | Choisir le numéro de série et le dossier de destination | `/sdcard/Download/Usque_VPNGate` |
| `-c, --country` | Filtrer par pays/région (séparés par virgule : ISO, anglais ou chinois) | `JP,US` ou `Japan,United States` |
| `--max-days`<br>`--min-days` | Durée maximale / minimale en jours (tri croissant par défaut) | `--max-days 7` |
| `--proto` | Filtre de protocole : `udp` / `tcp` / `both` | `udp` |
| `--min-speed`<br>`--max-ping` | Bande passante minimale (Mbps) / ping maximal affiché (ms) | `--min-speed 50` |
| `--exclude-public` | Exclure les relais publics académiques `public-vpn-*` | Désactivé |
| `--probe` | Lancer la sonde OpenVPN réelle et conserver uniquement les relais joignables | Désactivé |
| `--probe-proxy` | Proxy SOCKS5 pour la sonde : `auto` / `direct` / URL personnalisée | `socks5://127.0.0.1:7890` |
| `--name-template` | Modèle de nom (`{country}`, `{country_short}`, `{ip}`, `{port}`, `{proto}`, `{days}`) | `{country} {ip}` |
| `--limit` | Nombre maximal de relais à exporter/importer (`0` = illimité) | `0` |
| `--export-dir` | Répertoire cible pour l'export `.ovpn` par lots | `.\exported_ovpn` |
| `--import-usque` | Chiffrer et importer dans Usque sur ordinateur | Désactivé |
| `--replace` | Remplacer un profil existant de même point de terminaison ou nom | Ignore les doublons par défaut |
| `--list-usque`<br>`--prune-dead` | Lister / sonder et purger les profils OpenVPN morts dans Usque | À la demande |

---

<details>
<summary><strong>Structure du projet</strong></summary>

```text
vpngate2usque/
├── vpngate_to_usque.py         # Point d'entrée unifié CLI / GUI
├── start_gui.bat               # Lanceur silencieux Windows (pythonw)
├── start_gui.pyw               # Point d'entrée graphique Pythonw
├── 启动VPNGate导入工具.bat       # Lanceur Windows (chinois)
├── vpngate_usque/
│   ├── vpngate.py              # Collecte HTML + CSV et filtrage
│   ├── probe.py                # Sonde OpenVPN concurrente & SOCKS5 UDP ASSOCIATE
│   ├── usque_store.py
│   ├── crypto_gcm.py
│   ├── usque_clients.py
│   ├── cli.py                  # Analyseur CLI et orchestration par lots
│   └── gui.py                  # Interface Tkinter (thèmes sombre et clair aux tons froids) et gestion des profils Usque
├── docs/                       # Captures GUI et CLI
├── tests/
│   ├── test_usque_clients.py   # Stockage chiffré 4 plateformes, AES-GCM et ADB
│   ├── test_vpngate_probe.py   # Collecte double source, préréglages et sondes OpenVPN
│   ├── test_gui_smoke.py       # Tests de fumée de l’interface Tkinter
│   └── test_cli_security.py    # Tests CLI et audit sécurité/confidentialité du dépôt
└── LICENSE                     # Licence MIT
```

</details>

---

## Collaboration multi-clients

L’outil prend en charge l’importation chiffrée sur ordinateur et l’importation par lots sur Android.

Les **mainteneurs de clients VPN/proxy et contributeurs open source** sont vivement invités à collaborer pour étendre les adaptateurs multiplateformes :

- **Autres clients OpenVPN / proxy** : OpenVPN GUI, OpenVPN Connect, Tunnelblick, SoftEther, écosystème sing-box / Mihomo / Clash, v2rayN, NekoRay / NekoBox, etc.
- **Architecture modulaire** : découplage renforcé entre collecte, sonde protocolaire et adaptateurs cibles

N'hésitez pas à ouvrir une **Issue** ou soumettre une **Pull Request**.

---

## Avertissement & Licence

> [!WARNING]
> Ce projet est destiné exclusivement à l'apprentissage et à la recherche réseau. Veuillez respecter les lois locales ainsi que les conditions d'utilisation de VPNGate et d'Usque. **Ne transmettez jamais de données sensibles ni d'identifiants critiques via des relais VPN publics bénévoles.**

Distribué sous licence [MIT](./LICENSE).
