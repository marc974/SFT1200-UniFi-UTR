# Procédure d'installation et d'utilisation — GL.iNet Opal (GL-SFT1200) en mode UniFi UTR

Cette procédure permet d'installer, configurer, vérifier ou désinstaller complètement **SFT1200-UniFi-UTR** sur un **GL.iNet Opal GL-SFT1200** (firmware GL.iNet 4.8.3 / OpenWrt 18.06 d'origine, **sans flash**, **sans paquet C supplémentaire** et **sans aucune modification sur le contrôleur ou la passerelle UniFi**).

---

## 1. Prérequis

### Sur la passerelle / le contrôleur UniFi (pré-requis déjà en place)
Pour respecter la promesse **zéro modification côté UniFi** lors du déploiement de l'Opal, ces éléments doivent déjà être configurés sur votre passerelle / contrôleur UniFi :
1. **Serveur WireGuard actif** (ex. `Travel-GL-WireGuard`, sous-réseau `10.99.0.1/24`, port UDP `51820`) avec un profil client dédié pour l'Opal (`10.99.0.2/32`) et un nom DNS dynamique (`vpn.example.com:51820`).
2. **Règle pare-feu** autorisant le sous-réseau WireGuard (`10.99.0.0/24`) vers le port `8080/TCP` (inform) et les sous-réseaux maison souhaités.
3. **WLAN configurés** dans UniFi Network (ex. `Home-WiFi` Default, `IoT` VLAN 2, `Guest-Isolated` VLAN 30).

### Sur le GL.iNet Opal
1. Firmware GL.iNet 4.8.3 d'origine en mode routeur (`WAN` = `swport 0` / `eth0.2`, `LAN 1` = `swport 1`, `LAN 2` = `swport 2`, `br-lan` `192.168.8.1/24`).
   - *Topologie par défaut supportée* : LAN Opal `192.168.8.0/24`, LAN maison `10.0.0.0/24`, et blocage inter-VLAN `192.168.0.0/16` dans `wifi_sync.lua` (ces sous-réseaux ne sont **pas** réécrits automatiquement par `opal.local.json`).
2. **Client WireGuard GL.iNet (`wgclient1`)** configuré avec le profil de la passerelle UniFi :
   - Activé au démarrage (`network.wgclient1.disabled='0'`).
   - **Full-tunnel** : `AllowedIPs = 0.0.0.0/0` (tout le trafic Internet sort par la passerelle maison comme un UTR) ; le comportement fail-closed des VLAN isolés s'appuie sur la route `blackhole default proto static metric 254` de la table `1001` GL.iNet (avec `fwd_*_wan` présent en repli si WireGuard est désactivé).
   - `PersistentKeepalive = 25`, DNS maison (ex. `10.0.0.1`).
3. **Sauvegarde LuCI** exportée hors du dépôt avant toute modification (*System → Backup / Flash Firmware → Generate archive*) et vérifiée avec `verify_backup.py` (nécessite **Python >= 3.9** pour `str.removeprefix()`).

### Sur le poste Windows (`inflate.lua`, préparation SSH et `opal.local.json`)
1. **Télécharger `inflate.lua`** depuis [yesrab/openUF](https://github.com/yesrab/openUF) épinglé au commit `21505ccca65862301915c084b91b7e8078691d45` (git blob `37ae19d4f9df63e1ef343a34c9100189b7ede01b`) :
   ```powershell
   New-Item -ItemType Directory -Force -Path .\refs\openUF\openuf | Out-Null
   Invoke-WebRequest `
     -Uri "https://raw.githubusercontent.com/yesrab/openUF/21505ccca65862301915c084b91b7e8078691d45/openuf/inflate.lua" `
     -OutFile ".\refs\openUF\openuf\inflate.lua"
   ```
   *(Le chemin exact `refs\openUF\openuf\inflate.lua` est requis par `test_agent.py` ; le repli `inflate.lua` à la racine du dépôt ne concerne que l'installateur `Install-OpalService.ps1`.)*
2. **Préparer le dossier SSH local et la clé dédiée** (hors du dépôt, avec ACL Windows restreintes à l'utilisateur courant, vérifiées via `icacls "$sshDir"`) :
   ```powershell
   $sshDir = "$env:LOCALAPPDATA\SFT1200-UniFi-UTR\SSH"
   New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
   icacls "$sshDir"

   # Générer une clé RSA 3072 sans passphrase (portable Windows PowerShell 5.1 & PS 7 :
   # appuyer deux fois sur Entrée aux invites de passphrase — requis par BatchMode=yes)
   ssh-keygen -t rsa -b 3072 -C "opal-unifi-admin" -f "$sshDir\opal"

   # Extraire client_key_pin (format SHA256:... pour opal.local.json)
   ssh-keygen -lf "$sshDir\opal.pub"

   # Récupérer la clé hôte Dropbear et n'écrire known_hosts qu'après concordance
   # automatique et fail-closed de l'empreinte SHA256:... avec verify_backup.py :
   $backupPath  = "C:\chemin\vers\backup-GL-SFT1200.tar.gz"
   $expectedPin = (python -B verify_backup.py $backupPath).Trim()
   if (-not $expectedPin.StartsWith('SHA256:')) { throw "Format d'empreinte inattendu : $expectedPin" }

   $tmpScan = "$sshDir\host_scan.tmp"
   $scanLines = @(ssh-keyscan -t ssh-rsa 192.168.8.1 2>$null | Where-Object { $_ -and $_ -notmatch '^\s*#' })
   if ($scanLines.Count -ne 1) { throw "1 ligne ssh-rsa attendue, recu $($scanLines.Count)" }
   Set-Content -Encoding ascii -Path $tmpScan -Value $scanLines[0]
   $scannedPin = ((ssh-keygen.exe -lf $tmpScan) -split '\s+')[1]
   if ($scannedPin -cne $expectedPin) {
       Remove-Item -Force -ErrorAction SilentlyContinue $tmpScan
       throw "Ecart d'empreinte hote : scan=$scannedPin attendu=$expectedPin"
   }
   Move-Item -Force $tmpScan "$sshDir\known_hosts"
   ```
   - *Distinction importante* : `host_key_pin` contient l'empreinte `SHA256:...`, alors que `known_hosts` contient la ligne OpenSSH complète (`192.168.8.1 ssh-rsa AAAA...`).
   - *Portée sécurité* : la restriction `command="..."` posée par `Opal-Access.ps1` borne les IP source/destination et interdit PTY et forwarding, mais reste une clé d'administration `root` depuis l'IP LAN autorisée (ce n'est pas une allowlist de commandes).
3. **Configurer `opal.local.json`** : copier `opal.local.json.example` vers `opal.local.json` (ignoré par Git). **Seuls `Install-OpalService.ps1` et `Opal-Access.ps1` lisent `opal.local.json`** (`Preflight.ps1` contrôle la route directe `192.168.8.0/24 → 192.168.8.1`, et `verify_backup.py` prend l'archive en argument). Utiliser `%LOCALAPPDATA%` / `%USERPROFILE%` (pas `$HOME`) avec échappement `\\` en JSON :
   - `host_key_pin` et `client_key_pin` (`SHA256:...`),
   - `lan_source_ip` (IP Ethernet du poste Windows sur le LAN de l'Opal, ex. `192.168.8.100`),
   - `opal_lan_ip` (`192.168.8.1`),
   - `ssh_dir` (ex. `"%LOCALAPPDATA%\\SFT1200-UniFi-UTR\\SSH"`), `key_comment` (ex. `opal-unifi-admin`),
   - `backup_path` et `backup_sha256`,
   - `controller_ip` (`10.0.0.1`) et `wlan_id` (optionnel, `8..64` caractères hexadécimaux/tirets ; laisser `""` pour l'extraction automatique).
   - *Réinstallation* : une réinstallation (`-Mode Install`) conserve `controller_ip` et `wlan_id` déjà présents dans `/etc/config/opal_unifi`.

---

## 2. Installation depuis le poste Windows

Depuis le dossier du dépôt `SFT1200-UniFi-UTR` (poste Windows branché en Ethernet direct sur le LAN de l'Opal `192.168.8.0/24`) :

```powershell
# 1. Vérifier la route LAN directe (sans connexion SSH)
.\Preflight.ps1

# 2. Installer (première fois) puis vérifier la clé SSH dédiée épinglée
.\Opal-Access.ps1 -Mode Install
.\Opal-Access.ps1 -Mode Check

# 3. Lancer les tests hors ligne (optionnel — nécessite Python >= 3.9,
#    `python -m pip install cryptography`, `python -m pip install --target .deps "lupa==2.9"`,
#    `refs\openUF\openuf\inflate.lua`, et Node.js + Git Bash pour les contrôles JS/shell)
.\Preflight.ps1 -SelfTest
python -B test_agent.py -v
python -B -c "import sys; from pathlib import Path; sys.path.insert(0, '.deps'); from lupa.lua51 import LuaRuntime; LuaRuntime().execute(Path('test_travel.lua').read_text(encoding='utf8'))"

# 4. Installer l'agent Lua, procd, hook WireGuard, synchro Wi-Fi/VLAN/ports et page LuCI
.\Install-OpalService.ps1 -Mode Install

# 5. Vérifier que le service tourne et envoie des heartbeats
.\Install-OpalService.ps1 -Mode Status
```
*(Les modes `Install` et `Status` exécutent aussi un contrôle lecture seule sur la table `1001` GL.iNet : `TABLE1001_BLACKHOLE_OK`, ou `TABLE1001_BLACKHOLE_MISSING_WARN` accompagné d'un avertissement PowerShell si `blackhole default` est absente.)*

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
   - `opal-unifi` (`opal_run.lua` en `transport_mode='auto'`) détecte que le contrôleur (`10.0.0.1`) n'est plus local et **bascule automatiquement le transport de l'agent sur `wgclient1` (`10.99.0.2`)** via la table `1001`.
   - Les clients des VLAN isolés (`rt_unifi_v*`) restent routés vers la table `1001` (`blackhole default proto static metric 254` si WireGuard tombe, avec `fwd_*_wan` en repli uniquement si WireGuard est désactivé) tout en conservant l'isolation VLAN.
3. De retour sur le réseau local (`10.0.0.0/24` sur le WAN), le transport de l'agent (`opal_run.lua`) repasse automatiquement en direct sur `eth0.2` (route principale), tandis que les VLAN isolés restent régis par `rt_unifi_v*` vers la table `1001`.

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

## 6. Désinstallation (*best-effort*) et retour arrière

```powershell
.\Install-OpalService.ps1 -Mode Uninstall
```

Cette commande arrête et désactive `opal-unifi`, tente de supprimer les objets `unifi_v*` / `sw_unifi_v*` / `rt_unifi_v*`, le service `procd`, le hook `hotplug.d`, `/usr/lib/opal-unifi`, `/etc/config/opal_unifi` et la page LuCI, et exécute une **prévalidation globale** de l'ensemble de `/etc/opal-unifi/preinstall-uci` (`manifest_complete=1`, empreintes `md5:bytes`, `vlan_lan_ports`, `default_radio0.uci` et `default_radio1.uci`) **avant toute mutation de `vlan_lan.ports` ou d'une quelconque radio Wi-Fi** sans toucher au WAN, au LAN principal ni à GL.iNet, puis vérifie les valeurs restaurées après `uci commit` selon **3 issues strictement distinctes** :
1. **Désinstallation complète vérifiée** (`AFTER_OK`, `PREINSTALL_SNAPSHOT_REMOVED`, `UNINSTALLED_OK`, code `0`) : réservée aux restaurations disposant d'un manifeste complet, d'empreintes intactes et de toutes les preuves vérifiées ; `/etc/opal-unifi` est supprimé.
2. **Désinstallation partielle** (`AFTER_OK`, `UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED`, **sans** `UNINSTALLED_OK`, code `34`). PowerShell signale une erreur et conserve les fichiers restants dans `/etc/opal-unifi/preinstall-uci`. Vérifier les valeurs UCI avant toute restauration manuelle.
   - **Échec de la prévalidation** (11 des 15 cas partiels simulés). Le script saute la restauration et n’écrit rien dans `network.vlan_lan.ports`, `wireless.default_radio0` ni `wireless.default_radio1`. Le nettoyage des sections gérées par l’agent se poursuit.
   - **Prévalidation réussie** (4 cas sur 15). Une erreur de restauration, de nettoyage ou de vérification peut produire le code `34` après une partie ou la totalité des écritures. Dans `snapshot_mismatch` (`mismatch_ports=True`), la relecture simulée des ports renvoie une valeur différente alors que les ports et les deux radios sont déjà restaurés.
3. **Échec nécessitant restauration manuelle** (`exit 30` avant, `STILL_RUNNING` + `UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED` `exit 33`, ou `UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED` `exit 31`).

Exécuter les vérifications post-désinstallation obligatoires décrites dans [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md) ; la sauvegarde LuCI complète reste la référence de rollback. Retirer ensuite l'appareil via **Remove** dans UniFi Devices (et `.\Opal-Access.ps1 -Mode Remove` si souhaité pour révoquer la clé SSH dédiée).
