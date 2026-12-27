<div align="center">

# vpngate2usque

**Outil Python sans dépendance pour filtrer les relais VPNGate, sonder la poignée de main OpenVPN et importer avec chiffrement natif dans Usque (Windows)**

<sub>Collecte double source HTML + CSV · Sonde réelle OpenVPN · Stockage Windows DPAPI natif · Interface sombre GUI & CLI</sub>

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
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/Mode-GUI%20%2B%20CLI-2782d5?style=flat-square" alt="GUI and CLI">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square" alt="MIT License"></a>
</p>

</div>

---

## Présentation

`vpngate2usque` est un utilitaire purement écrit avec la bibliothèque standard Python (**zéro dépendance externe**) permettant de filtrer par lots les relais volontaires [VPNGate](https://www.vpngate.net/), d'exécuter une **véritable sonde de poignée de main OpenVPN**, d'exporter des fichiers `.ovpn` basés sur l'adresse IP, et d'**importer nativement les profils chiffrés via Windows DPAPI dans [Usque](https://github.com/GeorgeXie2333/usque-app)**.

L'outil fournit à la fois une **interface graphique sombre (Tkinter)** et une **interface en ligne de commande (CLI)** automatisable.

---

## Fonctionnalités clés

| Module | Capacités | Détails techniques |
| :--- | :--- | :--- |
| **Collecte double source** | Analyse conjointe du tableau HTML `vpngate.net/en/` et du flux CSV `/api/iphone/` | Restaure la majorité des ports **UDP** absents de l'API CSV et télécharge des profils `.ovpn` par **adresse IP** (sans nom DDNS) |
| **Filtrage & tri multicritères** | Pays/région, durée de fonctionnement, protocole, débit, latence, sessions, score | Accepte codes ISO, noms anglais ou chinois (`JP,US`, `Japan`, `日本,美国`) ; tri croissant par uptime par défaut pour privilégier les IP résidentielles récentes ; exclusion optionnelle de `public-vpn-*` |
| **Sonde réelle OpenVPN** | Envoi concurrent de `P_CONTROL_HARD_RESET_CLIENT_V2` | Vérifie la réponse `P_CONTROL_HARD_RESET_SERVER_V2` en direct ou via proxy SOCKS5 (`UDP ASSOCIATE` inclus, détection auto du proxy local ou d'Usque `127.0.0.1:1080`) |
| **Gestion native Usque** | Nommage personnalisé, déduplication, écriture atomique & nettoyage des nœuds morts | Conforme à la liste blanche OpenVPN d'Usque, au schéma Record v3, au chiffrement DPAPI (`Usque/chain-profiles/v1/{uuid}`) et au verrou `catalog.json.lock` ; protège le profil actif |

---

## Architecture

```mermaid
flowchart LR
    A["Collecte<br/>HTML + CSV"] --> B["Filtrage<br/>Pays · Jours · UDP"]
    B --> C["Sonde<br/>OpenVPN"]
    C --> D["Export .ovpn"]
    C --> E["Import DPAPI<br/>Usque"]
```

---

## Aperçu

<table>
  <tr>
    <td align="center"><strong>Interface GUI · Filtrage, Sonde, Export & Import</strong></td>
    <td align="center"><strong>Gestionnaire Usque · Vérification & Nettoyage</strong></td>
  </tr>
  <tr>
    <td><img src="./docs/gui_main.png" alt="Interface principale GUI"></td>
    <td><img src="./docs/gui_usque.png" alt="Gestionnaire de profils Usque"></td>
  </tr>
</table>

<p align="center">
  <img src="./docs/cli_preview.png" alt="Aperçu CLI" width="88%">
  <br>
  <sub>Mode CLI par lots : filtrage, sonde OpenVPN concurrente et import Usque</sub>
</p>

---

## Prérequis

| Composant | Requis | Remarques |
| :--- | :--- | :--- |
| **Système** | Windows 10 / 11 | Requis pour le chiffrement DPAPI vers Usque ; filtrage, sonde et export `.ovpn` fonctionnent sur tout OS |
| **Python** | Python `3.10+` | Bibliothèque standard uniquement — aucun `pip install` nécessaire |
| **Client cible** | [Client Windows Usque](https://github.com/GeorgeXie2333/usque-app) | Uniquement pour `--import-usque`, `--list-usque` et `--prune-dead` |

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
# Afficher les statistiques des pays/régions en ligne sur VPNGate
python vpngate_to_usque.py --list-countries

# Filtrer les relais UDP au Japon (uptime <= 7 jours), sonder OpenVPN et importer les 5 premiers dans Usque
python vpngate_to_usque.py -c JP --max-days 7 --proto udp --probe --limit 5 --import-usque

# Filtrage multi-régions + export .ovpn + import dans Usque
python vpngate_to_usque.py -c JP,US,KR --max-days 5 --min-speed 50 `
  --proto udp --probe --export-dir .\exported_ovpn --import-usque

# Lister les profils de chaîne déjà importés dans Usque
python vpngate_to_usque.py --list-usque

# Sonder tous les profils OpenVPN importés dans Usque et supprimer ceux injoignables (profil actif protégé)
python vpngate_to_usque.py --prune-dead
```

---

## Options CLI

| Option | Description | Défaut / Exemple |
| :--- | :--- | :--- |
| `--gui` | Lancer l'interface graphique | Comportement par défaut sans argument |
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
| `--import-usque` | Importer automatiquement avec chiffrement dans Usque local | Désactivé |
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
│   ├── usque_store.py          # Record v3, chiffrement Windows DPAPI & verrou atomique
│   ├── cli.py                  # Analyseur CLI et orchestration par lots
│   └── gui.py                  # Interface sombre Tkinter et gestionnaire Usque
├── docs/                       # Captures GUI et CLI
└── LICENSE                     # Licence MIT
```

</details>

---

## Collaboration multi-clients

Actuellement, `vpngate2usque` importe nativement les profils VPNGate vérifiés dans **Usque sous Windows** tout en permettant l'export standard `.ovpn` pour tout autre client.

Les **mainteneurs de clients VPN/proxy et contributeurs open source** sont vivement invités à collaborer pour étendre les adaptateurs multiplateformes :

- **Usque multiplateforme** : macOS (Keychain), Linux (Secret Service), synchronisation Android
- **Autres clients OpenVPN / proxy** : OpenVPN GUI, OpenVPN Connect, Tunnelblick, SoftEther, écosystème sing-box / Mihomo / Clash, v2rayN, NekoRay / NekoBox, etc.
- **Architecture modulaire** : découplage renforcé entre collecte, sonde protocolaire et adaptateurs cibles

N'hésitez pas à ouvrir une **Issue** ou soumettre une **Pull Request**.

---

## Avertissement & Licence

> [!WARNING]
> Ce projet est destiné exclusivement à l'apprentissage et à la recherche réseau. Veuillez respecter les lois locales ainsi que les conditions d'utilisation de VPNGate et d'Usque. **Ne transmettez jamais de données sensibles ni d'identifiants critiques via des relais VPN publics bénévoles.**

Distribué sous licence [MIT](./LICENSE).
