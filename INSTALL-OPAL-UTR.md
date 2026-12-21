# Procédure d'installation et d'utilisation — GL.iNet Opal (GL-SFT1200) en mode UniFi UTR

Cette procédure permet d'installer, configurer, vérifier ou désinstaller complètement **SFT1200-UniFi-UTR** sur un **GL.iNet Opal GL-SFT1200** (firmware GL.iNet 4.8.3 / OpenWrt 18.06 d'origine, **sans flash**, **sans paquet C supplémentaire** et **sans aucune modification sur le contrôleur ou la passerelle UniFi**).

---

## 1. Prérequis

### Sur la passerelle / le contrôleur UniFi
1. **Serveur WireGuard actif** (ex. `Travel-GL-WireGuard`, sous-réseau `10.99.0.1/24`, port UDP `51820`) avec un profil client dédié pour l'Opal (`10.99.0.2/32`) et un nom DNS dynamique (`vpn.example.com:51820`).
2. **Règle pare-feu** autorisant le sous-réseau WireGuard (`10.99.0.0/24`) vers le port `8080/TCP` (inform) et les sous-réseaux maison souhaités.
3. **WLAN configurés** dans UniFi Network (ex. `Home-WiFi` Default, `IoT` VLAN 2, `Guest-Isolated` VLAN 30).

### Sur le GL.iNet Opal
1. Firmware GL.iNet 4.8.3 d'origine en mode routeur (`WAN` = `swport 0` / `eth0.2`, `LAN 1` = `swport 1`, `LAN 2` = `swport 2`, `br-lan` `192.168.8.1/24`).
2. **Client WireGuard GL.iNet (`wgclient1`)** configuré avec le profil de la passerelle UniFi :
   - Activé au démarrage (`network.wgclient1.disabled='0'`).
   - **Full-tunnel** : `AllowedIPs = 0.0.0.0/0` (tout le trafic Internet sort par la passerelle maison comme un UTR).
   - `PersistentKeepalive = 25`, DNS maison (ex. `10.0.0.1`).
3. **Sauvegarde LuCI** exportée hors du dépôt avant toute modification (*System → Backup / Flash Firmware → Generate archive*) et vérifiée avec `verify_backup.py`.

### Sur le poste Windows (configuration locale `opal.local.json`)
1. Placer `inflate.lua` (issu d'openUF) dans `refs\openUF\openuf\inflate.lua` (ou à la racine du dépôt).
2. Générer une clé SSH RSA dédiée (`opal` / `opal.pub`) dans un dossier local hors du dépôt (ex. `%LOCALAPPDATA%\SFT1200-UniFi\SSH`) et préparer `known_hosts` avec l'empreinte Dropbear vérifiée par `verify_backup.py`.
3. Copier `opal.local.json.example` vers `opal.local.json` (ignoré par Git) et renseigner :
   - `host_key_pin` et `client_key_pin` (`SHA256:...`),
   - `lan_source_ip` (IP Ethernet du poste Windows sur le LAN de l'Opal, ex. `192.168.8.100`),
   - `opal_lan_ip` (`192.168.8.1`),
   - `ssh_dir`, `key_comment` (ex. `opal-unifi-admin`),
   - `backup_path` et `backup_sha256`,
   - `controller_ip` (`10.0.0.1`) et `wlan_id` (optionnel, laisser `""` pour l'extraction automatique).

---

## 2. Installation depuis le poste Windows

Depuis le dossier du dépôt `SFT1200-UniFi-UTR` (poste Windows branché en Ethernet direct sur le LAN de l'Opal `192.168.8.0/24`) :

```powershell
# 1. Vérifier la route LAN directe (sans connexion SSH)
.\Preflight.ps1

# 2. Installer (première fois) puis vérifier la clé SSH dédiée épinglée
.\Opal-Access.ps1 -Mode Install
.\Opal-Access.ps1 -Mode Check

# 3. Lancer les tests hors ligne (optionnel)
.\Preflight.ps1 -SelfTest
python -B test_agent.py -v

# 4. Installer l'agent Lua, procd, hook WireGuard, synchro Wi-Fi/VLAN/ports et page LuCI
.\Install-OpalService.ps1 -Mode Install

# 5. Vérifier que le service tourne et envoie des heartbeats
.\Install-OpalService.ps1 -Mode Status
```

### Fichiers installés sur l'Opal
| Chemin sur l'Opal | Rôle |
|---|---|
| `/usr/lib/opal-unifi/*.lua` | 11 modules Lua : `crypto_pure.lua` (AES-128-CBC/GCM pur Lua), `agent.lua`, `inflate.lua`, `opal.lua`, `travel.lua`, `state_store.lua`, `wifi_collect.lua`, `port_collect.lua`, `wifi_sync.lua`, `port_sync.lua`, `opal_run.lua` |
| `/etc/init.d/opal-unifi` | Service `procd` (`START=99`, `respawn` automatique, logs expurgés dans `logread`) |
| `/etc/config/opal_unifi` | Configuration UCI (`enabled=1`, `profile=U7IW`, `controller_ip=10.0.0.1`, `transport_mode=auto`, `wg_iface=wgclient1`, `wifi_sync=1`) |
| `/etc/opal-unifi/state.json` | État d'adoption (`0600` dans un dossier `0700`) — jamais affiché dans les logs |
| `/etc/hotplug.d/iface/99-opal-unifi` | Relance automatique de `wgclient1` dès qu'un WAN/répéteur/USB monte |
| `/usr/lib/lua/luci/{controller,model/cbi,view}/opal_unifi*` | Interface Web LuCI **Services → UniFi UTR** |

---

## 3. Première adoption et configuration des ports dans UniFi

1. Ouvrir **UniFi Network → UniFi Devices** sur le contrôleur : l'Opal apparaît comme **`AC IW`** (`U7IW`, `6.8.2`, `Click to Adopt`).
2. Cliquer sur **Adopt** (et le renommer par exemple **`Opal UTR`**).
3. En ~15 secondes, l'Opal bascule en **AES-128-GCM**, sauvegarde `/etc/opal-unifi/state.json` en `0600`, synchronise les SSID et remonte les clients Wi-Fi et filaires.
4. Pour piloter les 2 ports LAN depuis **Port Manager** :
   - Ouvrir **Devices → AC IW → Settings** et activer **Port VLAN**.
   - **Port 1** (`PoE Out + Data`) correspond à **LAN 1** (`swport 1`).
   - **Port 2** (`Data`) correspond à **LAN 2** (`swport 2`).
   - **Port 3** (`PoE In + Data`) correspond au **WAN** (`swport 0`, uplink).
   - **Native VLAN** (`Default`, `IoT (2)`, `Guest-Isolated (30)`) et **Tagged VLAN Management** (`Block All`, `Allow All`, `Custom`) sont appliqués matériellement sur `switch0` :
     - VLAN `1` (`Default`) → `eth0.1` / `br-lan` (`192.168.8.1/24`)
     - VLAN `2` (`IoT`) → VLAN interne `102` (`eth0.102`, pour préserver `vlan_wan` sur VLAN `2` / `eth0.2`) → `br-unifi_v2` (`192.168.102.1/24`)
     - VLAN `30` (`Guest-Isolated`) → vrai tag 802.1Q `30` (`eth0.30`) → `br-unifi_v30` (`192.168.130.1/24`)
     - **Protections VLAN isolés (`unifi_v*`)** : routage forcé vers `wgclient1` (`table 1001`, fail-closed `blackhole`) via règle UCI `rt_unifi_v<vid>` en priorité **`5500`** avec interface entrante `in` (`br-unifi_v<vid>`) — placée avant la règle `6000` de GL `kmwan` — et blocage pare-feu vers `10.0.0.0/24` (`Block-unifi_v*-HomeLAN`), `192.168.8.0/24` (`Block-unifi_v*-OpalLAN`) et `192.168.0.0/16` (`Block-unifi_v*-Private192`, isolation inter-VLAN).
   - *Note matérielle* : **Auto Negotiate Link Speed** reste en Auto (le pilote noyau `sfax8_eswitch` expose `link` en lecture seule).

---

## 4. Utilisation en voyage (comportement UTR automatique)

1. **Brancher le câble WAN** (hôtel, bureau, etc.) — ou connecter l'Opal en **répéteur Wi-Fi / partage USB** depuis `http://192.168.8.1/` (les hotspots déjà enregistrés se reconnectent automatiquement).
2. Dès que le WAN obtient une IP :
   - `wgclient1` monte automatiquement en **full-tunnel (`0.0.0.0/0`)** vers la passerelle UniFi maison.
   - `opal-unifi` (`transport_mode='auto'`) détecte que le contrôleur (`10.0.0.1`) n'est plus local et **bascule automatiquement sur `wgclient1` (`10.99.0.2`)** via la table `1001`.
   - Tous les appareils (sur `Home-WiFi`, `IoT`, `Guest-Isolated` ou LAN 1/LAN 2) sortent par le tunnel WireGuard tout en conservant l'isolation VLAN.
3. De retour sur le réseau local (`10.0.0.0/24` sur le WAN), l'agent repasse automatiquement en direct sur `eth0.2`.

---

## 5. Administration, journaux et dépannage

- **Interface LuCI** : `http://192.168.8.1:8080/cgi-bin/luci/admin/services/opal_unifi` (**Services → UniFi UTR**)
  - **Overview** : statut du service (`PID`), badge global (`Healthy`, `Stale`, `WG Down`, `WG Unverified`, `VPN Down`), adoption + AES-128-GCM, route active (`eth0.2` ou `wgclient1`), section **Travel & WireGuard Diagnostics** (mode `Home` / `Travel`, état uplink/contrôleur/VPN, âge du handshake WireGuard et détection de tunnel down ou non vérifié), VAPs / clients Wi-Fi & filaires, boutons **Start / Stop / Restart**, journaux expurgés.
  - **Settings** : activation, profil (`U7IW` / `U7HD` / `U6IW`), IP/port contrôleur, mode de transport (`auto` / `wg` / `lan`), interface WireGuard, `wlan_id`, activation/désactivation de `wifi_sync`.
- **Commandes PowerShell** :
  ```powershell
  .\Install-OpalService.ps1 -Mode Status
  .\Install-OpalService.ps1 -Mode Logs
  .\Install-OpalService.ps1 -Mode Restart
  ```

---

## 6. Désinstallation complète (retour arrière propre)

```powershell
.\Install-OpalService.ps1 -Mode Uninstall
```

Cette commande arrête et désactive `opal-unifi`, restaure `network.vlan_lan.ports` et `wireless.default_radio0/1` depuis `/etc/opal-unifi/preinstall-uci/`, supprime tous les objets `unifi_v*` / `sw_unifi_v*`, le service `procd`, le hook `hotplug.d`, `/usr/lib/opal-unifi`, `/etc/opal-unifi`, `/etc/config/opal_unifi` et la page LuCI sans toucher au WAN, au LAN principal ni à GL.iNet. Retirer ensuite l'appareil via **Remove** dans UniFi Devices (et `.\Opal-Access.ps1 -Mode Remove` si souhaité pour révoquer la clé SSH dédiée).
