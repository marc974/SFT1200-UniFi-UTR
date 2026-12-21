# Plan de qualification sur matériel réel — SFT1200-UniFi-UTR (v2.0)

Ce document définit le protocole de qualification sur le routeur **GL.iNet Opal (GL-SFT1200)** pour la version **v2.0**. Il complète [INSTALL-OPAL-UTR.md](INSTALL-OPAL-UTR.md) et [README.md](README.md).

> **Règle absolue** : aucune étape sur matériel réel ne doit être lancée sans accord explicite, sans sauvegarde vérifiée ni sans accès filaire LAN de secours. Ne jamais modifier la passerelle UniFi, `vlan_wan` (`swport 0`, VLAN `2`, `eth0.2`), `sta1`, `br-lan` (`192.168.8.1`), le NAT/DHCP/pare-feu principal, `wgclient1` (table `1001`), Dropbear `root` ni l'interface GL.iNet.

---

## 1. Prérequis et garde-fous

### 1.1 Validation hors ligne préalable (bloquant)
Prérequis hors ligne : **Python >= 3.9**, `python -m pip install cryptography`, `python -m pip install --target .deps "lupa==2.9"`, `refs\openUF\openuf\inflate.lua` (issu de [yesrab/openUF](https://github.com/yesrab/openUF) au commit `21505ccca65862301915c084b91b7e8078691d45`), ainsi que **Node.js** et **Git Bash** pour les contrôles JS/shell.

Exécuter les suites hors ligne depuis la racine du dépôt sur le poste Windows :

```powershell
.\Preflight.ps1 -SelfTest
python -B test_agent.py -v
python -B -c "import sys; from pathlib import Path; sys.path.insert(0, '.deps'); from lupa.lua51 import LuaRuntime; LuaRuntime().execute(Path('test_travel.lua').read_text(encoding='utf8'))"
```

Critère **GO** :
- `Preflight.ps1 -SelfTest` affiche `OK - 9 tests locaux, aucun acces reseau.`
- `test_agent.py` passe **100 %** (`Ran 49 tests ... OK`, 0 skipped : cryptographie AES-128-CBC/GCM, filtres garde-fous, `wifi_sync`, `port_sync`, rendu ES5 LuCI dans Node.js, validation syntaxique PowerShell/`bash -n`, compatibilité AST Python 3.9, validateurs et simulations hors ligne d'`Install-OpalService.ps1` et `Opal-Access.ps1`, validité JSON d'`opal.local.json.example`).
- `test_travel.lua` affiche `OK - 42 passive travel cases, Lua 5.1`.

### 1.2 Accès filaire LAN de secours et pré-vérification réseau
- [ ] Poste Windows connecté en **Ethernet direct** sur un port LAN de l'Opal (ex. `192.168.8.100` → `192.168.8.1`), sans tunnel VPN actif interceptant `192.168.8.0/24`.
- [ ] Fichier local `opal.local.json` renseigné à partir de `opal.local.json.example` (lu uniquement par `Install-OpalService.ps1` et `Opal-Access.ps1` ; `Preflight.ps1` teste directement `192.168.8.0/24 → 192.168.8.1` et `verify_backup.py` prend l'archive en argument). Topologie par défaut supportée : `192.168.8.0/24` (LAN Opal), `10.0.0.0/24` (LAN maison), `192.168.0.0/16` bloqué en inter-VLAN dans `wifi_sync.lua` (non réécrits par `opal.local.json`).
- [ ] Serveur WireGuard et règle pare-feu `8080/TCP` déjà configurés côté passerelle UniFi (zéro modification côté UniFi durant la qualification).
- [ ] Exécuter le contrôle de route locale (sans connexion SSH ni trafic contrôleur) :
  ```powershell
  .\Preflight.ps1
  ```
  Critère **GO** : sortie exacte `LAN direct et TCP 22 disponibles. Identite et empreinte SSH encore a verifier.`
- [ ] Vérifier l'accès SSH dédié épinglé :
  ```powershell
  .\Opal-Access.ps1 -Mode Check
  ```
  Critère **GO** : sortie contenant `OPAL_LAN_OK` et `NONINTERACTIVE_OK`.
- [ ] Garder l'interface Web GL.iNet (`http://192.168.8.1/`) et LuCI (`http://192.168.8.1:8080/cgi-bin/luci/`) accessibles sur le poste de secours.

### 1.3 Dépendance `inflate.lua` (dossier `refs/` ignoré par Git)
- [ ] Télécharger `openuf/inflate.lua` depuis [yesrab/openUF](https://github.com/yesrab/openUF) au commit `21505ccca65862301915c084b91b7e8078691d45` (git blob `37ae19d4f9df63e1ef343a34c9100189b7ede01b`) :
  ```powershell
  New-Item -ItemType Directory -Force -Path .\refs\openUF\openuf | Out-Null
  Invoke-WebRequest `
    -Uri "https://raw.githubusercontent.com/yesrab/openUF/21505ccca65862301915c084b91b7e8078691d45/openuf/inflate.lua" `
    -OutFile ".\refs\openUF\openuf\inflate.lua"
  ```
- [ ] Vérifier la présence locale de `refs\openUF\openuf\inflate.lua` (requis par `test_agent.py` ; le repli `inflate.lua` à la racine du dépôt ne concerne que l'installateur) :
  ```powershell
  Test-Path -LiteralPath .\refs\openUF\openuf\inflate.lua -PathType Leaf
  ```
  `Install-OpalService.ps1 -Mode Install` refuse de démarrer si ce fichier est absent ou vide. Note : lors d'une réinstallation, `controller_ip` et `wlan_id` déjà présents dans `/etc/config/opal_unifi` sont conservés.

---

## 2. Procédure de sauvegarde complète avant intervention

Aucune modification ne doit être appliquée tant que la sauvegarde n'est pas archivée hors du dépôt et contrôlée.

1. **Exporter une sauvegarde fraîche** depuis LuCI (*System → Backup / Flash Firmware → Generate archive*) dans un dossier local hors du dépôt Git.
2. **Contrôler son intégrité et l'empreinte Dropbear** :
   ```powershell
   $backup = "C:\chemin\vers\backup-GL-SFT1200.tar.gz"
   (Get-FileHash $backup -Algorithm SHA256).Hash
   python -B verify_backup.py $backup
   ```
   Critère **GO** :
   - SHA-256 reporté dans `opal.local.json` (`backup_sha256`).
   - `verify_backup.py` affiche l'empreinte `SHA256:...` correspondant à `host_key_pin` (valide en mémoire les 6 fichiers UCI `network`, `wireless`, `dhcp`, `firewall`, `system`, `dropbear` et l'empreinte RSA Dropbear sans rien extraire).
3. **Noter l'état initial avant installation** (si un service `opal-unifi` antérieur est déjà présent) :
   ```powershell
   .\Install-OpalService.ps1 -Mode Status
   ```
   Note : lors de `-Mode Install`, le script enregistre automatiquement un instantané pré-installation scellé dans `/etc/opal-unifi/preinstall-uci/` (`manifest` avec empreintes `md5:bytes` + sentinelle `manifest_complete=1`, `vlan_lan_ports`, `default_radio0.uci`, `default_radio1.uci`, dossier `0700`, fichiers `0600`) s'il n'existe pas déjà.

---

## 3. Checklist exécutable étape par étape (GO / NO-GO)

### Étape A — Installation, service, permissions et ressources (RAM / CPU)
1. Lancer l'installation :
   ```powershell
   .\Install-OpalService.ps1 -Mode Install
   ```
   Critère **GO** : présence des marqueurs `OPAL_LAN_OK`, `BEFORE_OK`, `SERVICE_PID=<pid>`, `ENABLED=/etc/rc.d/S99opal-unifi`, `LUCI_INSTALLED=yes`, `HOTPLUG_INSTALLED=yes`, `TABLE1001_BLACKHOLE_OK` (si `TABLE1001_BLACKHOLE_MISSING_WARN` apparaît avec un avertissement PowerShell, vérifier la table `1001` GL.iNet avant de conclure au fail-closed), `AFTER_OK`, code retour `0`.
2. Vérifier le statut et les journaux expurgés :
   ```powershell
   .\Install-OpalService.ps1 -Mode Status
   .\Install-OpalService.ps1 -Mode Logs
   ```
   Critère **GO** : `PID` numérique actif, `STATE_FILE=present`, aucun secret (`authkey`, clé WPA, clé privée WireGuard) dans les journaux.
3. Contrôler les permissions et les ressources en lecture seule sur le routeur (via session SSH LAN dédiée) :
   - `ls -ld /etc/opal-unifi /etc/opal-unifi/preinstall-uci` → mode `drwx------` (`0700`).
   - `ls -l /etc/opal-unifi/state.json` → mode `-rw-------` (`0600`), absence de fichier orphelin `/etc/opal-unifi/state.json.tmp`.
   - `ls /usr/lib/opal-unifi/` → présence des 11 modules Lua (`crypto_pure.lua`, `agent.lua`, `inflate.lua`, `opal.lua`, `travel.lua`, `state_store.lua`, `wifi_collect.lua`, `port_collect.lua`, `wifi_sync.lua`, `port_sync.lua`, `opal_run.lua`).
   - `free` et `top -bn1 | head -n 15` → mémoire disponible cohérente, CPU de `opal_run.lua` faible au repos.
- **NO-GO** : permissions différentes de `0700`/`0600`, présence d'un secret dans `logread`, `check_router` en échec, ou fuite mémoire / boucle CPU soutenue → exécuter immédiatement la section 4.

### Étape B — Télémétrie UniFi Network et dashboard LuCI
1. Ouvrir **UniFi Network → UniFi Devices** sur le contrôleur :
   - Critère **GO** : l'Opal (`U7IW` / `AC IW`) est **Connected**, chiffré en **AES-128-GCM**, télémétrie CPU/RAM/uptime et clients Wi-Fi/LAN remontée, aucune commande dangereuse (`reboot`, `upgrade`, `setdefault`, `system_cfg` WAN/LAN/SSH) appliquée.
2. Ouvrir LuCI : `http://192.168.8.1:8080/cgi-bin/luci/admin/services/opal_unifi` (**Services → UniFi UTR**) :
   - **Cas nominal maison** : badge global **`Healthy`** (vert), carte Adoption **`GCM`**, section *Travel & WireGuard Diagnostics* affichant **`Home Direct`** (`Mode: Home`, `Uplink: WAN Ethernet`, `Controller: Online`).
   - **Cas voyage via `wgclient1`** (route active sur `wgclient1`, handshake ≤ 180 s) : badge Travel **`Travel (Partial)`** (bleu — normal car `internet` reste `Unknown` sans preuve active) ou **`Travel Ready`** si `internet=online` est fourni, et `WG Handshake Age` avec badge **`Fresh`**.
   - **Cas données périmées / handshake ancien / tunnel coupé** : si l'âge du statut dépasse `max(interval * 3, 60)` secondes ou si le handshake WireGuard dépasse `180 s`, le badge global passe à **`Stale`** (orange) ; si `wgclient1` est coupé ou sans handshake prouvé, l'interface affiche **`WG Down`** / **`VPN Down`** ou **`WG Unverified`** et ne reste jamais faussement **`Healthy`**.
- **NO-GO** : erreur JavaScript dans la console navigateur, affichage d'un secret, ou badge `Healthy` maintenu alors que le service ou WireGuard est arrêté / figé.

### Étape C — Pilote Wi-Fi SiFlower réel, VAP suffixées et préservation de `sta1`
1. Vérifier que les pilotes `sf16a18_lb_fmac` / `sf16a18_hb_fmac` montent tous les SSID synchronisés :
   - `uci show wireless | grep -E '^wireless\.(default_radio[01]|unifi_v[0-9]+_r[01](_[0-9]+)?|sta1)'`
   - `iwinfo` (vérifier les `ESSID`, canaux et `ifname` distincts, sans collision sur `wlan0`, `wlan1` ou `sta1`).
2. **Test VAP suffixées** (plusieurs SSID sur la même radio et le même VLAN, y compris sur `lan` / `vid=0`) :
   - Critère **GO** : chaque VAP secondaire possède une section `wireless.unifi_v<vid>_r[01]_<5chiffres>` et un `ifname` unique `wlan<r>u<vid>_<5chiffres>`, tous en `encryption='psk2'` (aucun SSID ouvert créé par `wifi_sync.lua`).
3. **Préservation de `sta1`** (répéteur GL.iNet) :
   - Critère **GO** : aucune section `sta1` ni `mode='sta'` n'est modifiée ou supprimée par `wifi_sync.lua`.
- **NO-GO** : disparition/altération de `sta1`, collision d'`ifname`, création d'un SSID sans clé WPA (`encryption='none'`), ou plantage du pilote SiFlower (`dmesg | tail -n 30`) → rollback section 4.

### Étape D — Ports et VLAN physiques (`switch0`)
1. Vérifier la protection matérielle sur `switch0` :
   - `uci show network.vlan_wan` → toujours `swport 0`, VLAN `2`, `eth0.2` intact.
   - `swconfig dev switch0 show` → vérifier les ports sur `vlan 1` (`br-lan`), `vlan 2` (`vlan_wan` inchangé), `vlan 102` (remapping matériel du VLAN logique UniFi `2` → `eth0.102`), `vlan 30` (`eth0.30`).
2. **Anti-lockout SSH VLAN 1** :
   - Vérifier que `port_sync.lua` refuse (`vlan1_admin_lockout` / `vlan1_admin_tagged_only`) tout plan retirant le VLAN `1` natif des deux ports LAN (`LAN 1` et `LAN 2`), et refuse toute collision VLAN `2` + `102` (`switch_vlan_collision`).
   - Vérifier que `ssh` sur `192.168.8.1` reste joignable depuis le poste LAN après application d'un plan valide.
3. **Bridges, DHCP, routage et zones pare-feu** :
   - `uci show network | grep unifi_v`, `uci show dhcp | grep unifi_v`, `uci show firewall | grep unifi_v`, `ip rule show`.
   - Critère **GO** : présence des interfaces `unifi_v<vid>`, règles `rt_unifi_v<vid>` (`lookup '1001'`, priorité `5500`, `in 'unifi_v<vid>'` devant la règle `6000` de GL `kmwan`), plages DHCP dédiées, et règles pare-feu bloquant `10.0.0.0/24` (`Block-unifi_v*-HomeLAN`), `192.168.8.0/24` (`Block-unifi_v*-OpalLAN`) et `192.168.0.0/16` (`Block-unifi_v*-Private192`).
- **NO-GO** : modification de `vlan_wan` / port `0` / `eth0.2`, perte d'accès SSH LAN, ou fuite de trafic d'un VLAN isolé vers `192.168.8.1`, `10.0.0.0/24` ou le WAN direct.

### Étape E — Test en panne WireGuard (fail-closed)
Simuler une panne réversible du tunnel WireGuard (sans modifier durablement `wgclient1`) et observer un VLAN isolé (`IoT` VLAN 2 → `192.168.102.0/24` ou `Guest-Isolated` VLAN 30 → `192.168.130.0/24`) :
- [ ] **DHCP** : un client obtient une adresse dans `192.168.<100+vid>.100-199`.
- [ ] **DNS** : résolution DNS opérationnelle via l'Opal (règle `Allow-unifi_v*-DNS`, port `53`).
- [ ] **Isolation** : trafic vers `192.168.8.1` (Opal), `10.0.0.1` (maison) et les autres VLANs `192.168.0.0/16` **rejeté** (`REJECT`).
- [ ] **Fail-closed WAN** : le routage des clients VLAN (`rt_unifi_v*` vers table `1001`, distinct du transport de l'agent `opal_run.lua` qui peut basculer sur le LAN/route principale en mode `auto`) s'appuie sur le `blackhole default proto static metric 254` de la table `1001` GL.iNet (vérifié automatiquement par `Install-OpalService.ps1 -Mode Install` et `-Mode Status` via `TABLE1001_BLACKHOLE_OK` / `TABLE1001_BLACKHOLE_MISSING_WARN`) tant que `wgclient1` est coupé (aucune fuite WAN en clair ; `fwd_*_wan` reste présent en repli uniquement si WireGuard est désactivé) et reprend automatiquement dès le rétablissement du tunnel.
- [ ] **Diagnostic LuCI** : la section *Travel & WireGuard Diagnostics* reflète honnêtement l'état dégradé (`WG Down` / `VPN Down` / `Stale`) sans afficher `Healthy`.
- **NO-GO** : accès possible à `192.168.8.1` ou `10.0.0.0/24` depuis un VLAN isolé, fuite WAN en clair, ou perte de `br-lan` / `dnsmasq` / `uhttpd`.

### Étape F — Endurance courte (15 à 30 minutes)
1. Laisser l'agent tourner 15 à 30 minutes avec des clients connectés et au moins un redémarrage propre (`.\Install-OpalService.ps1 -Mode Restart`).
2. Vérifier :
   - `.\Install-OpalService.ps1 -Mode Status` et `.\Install-OpalService.ps1 -Mode Logs` : heartbeats réguliers, 0 crash `procd`, 0 fuite de secret.
   - `free` : mémoire stable (pas de dérive continue).
   - `dmesg` : aucune erreur répétée sur `sf16a18_*` ou `sfax8_eswitch`.
- **NO-GO** : redémarrages répétés de `opal_run.lua`, dérive mémoire, ou déconnexion persistante dans UniFi Network.

---

## 4. Procédure de retour arrière (Rollback)

### 4.1 Rollback *best-effort* via `Install-OpalService.ps1 -Mode Uninstall`
`-Mode Uninstall` constitue une tentative *best-effort* de restauration UCI assortie de contrôles post-désinstallation obligatoires ; la sauvegarde LuCI complète (section 4.2) reste la référence de rollback.
1. Exécuter depuis le poste Windows sur le LAN direct :
   ```powershell
   .\Install-OpalService.ps1 -Mode Uninstall
   ```
   Critère **GO** (issue 1 sur 3, strictement exclusive) : présence de `OPAL_LAN_OK`, `BEFORE_OK`, `AFTER_OK`, `PREINSTALL_SNAPSHOT_REMOVED`, `UNINSTALLED_OK`, code retour `0` (exige la prévalidation globale de tout `preinstall-uci` — `manifest_complete=1`, empreintes `md5:bytes` intactes, `vlan_lan_ports`, `default_radio0.uci` et `default_radio1.uci` — avant toute mutation de `vlan_lan.ports` ou d'une radio Wi-Fi).
   - **Issue 2 — Désinstallation partielle** (`AFTER_OK`, `UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED`, **sans** `UNINSTALLED_OK`, code `34`). PowerShell signale une erreur et conserve les fichiers restants dans `/etc/opal-unifi/preinstall-uci`. Vérifier les valeurs UCI avant toute restauration manuelle (section 4.2).
     - **Échec de la prévalidation** (11 des 15 cas partiels simulés). Le script saute la restauration et n’écrit rien dans `network.vlan_lan.ports`, `wireless.default_radio0` ni `wireless.default_radio1`. Le nettoyage des sections gérées par l’agent se poursuit.
     - **Prévalidation réussie** (4 cas sur 15). Une erreur de restauration, de nettoyage ou de vérification peut produire le code `34` après une partie ou la totalité des écritures. Dans `snapshot_mismatch` (`mismatch_ports=True`), la relecture simulée des ports renvoie une valeur différente alors que les ports et les deux radios sont déjà restaurés.
   - **Issue 3 — Échec (`exit 30` / `31` / `33`)** : `check_router` en échec (`exit 30` avant ou `UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED` `exit 31` après) ou processus encore actif (`STILL_RUNNING` + `UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED` `exit 33`) → appliquer immédiatement la section 4.2.
2. Vérifications post-désinstallation obligatoires :
   - **Processus et fichiers** : `pgrep -f '/usr/lib/opal-unifi/opal_run.lua'` vide ; `/usr/lib/opal-unifi`, `/etc/config/opal_unifi`, `/etc/init.d/opal-unifi`, `/etc/hotplug.d/iface/99-opal-unifi` et les fichiers LuCI `opal_unifi` supprimés (`/etc/opal-unifi` supprimé uniquement si `PREINSTALL_SNAPSHOT_REMOVED`).
   - **Suppression effective de toutes les VAP suffixées** :
     ```sh
     uci show wireless | grep 'unifi_v'
     ```
     Doit retourner **vide** (aucune section `unifi_v<n>_r[01]` ni `unifi_v<n>_r[01]_<digits>`, y compris `unifi_v0_r*` sur `lan`).
   - **Restauration UCI antérieure** : vérifier que `uci get network.vlan_lan.ports` correspond bien à la valeur pré-installation (ou `'1 2 5t'` par défaut) et que `wireless.default_radio0` / `wireless.default_radio1` ont retrouvé leur configuration d'origine.
   - **Services rechargés et routeur sain** : `network`, `dnsmasq`, `firewall` et `wifi` ont été rechargés par `Uninstall` ; confirmer `br-lan` (`192.168.8.1`), `vlan_wan` (`eth0.2`), Wi-Fi d'origine, `wgclient1` et accès Internet.
3. Côté UniFi Network (si l'appareil avait été adopté) : retirer l'entrée via **Remove** dans *UniFi Devices*.

### 4.2 Rollback d'urgence manuel depuis la sauvegarde
À utiliser uniquement si `Uninstall` échoue ou si la configuration UCI est incohérente :
1. Contrôler l'intégrité de l'archive de sauvegarde avant restauration (`Get-FileHash` + `python -B verify_backup.py`).
2. Depuis LuCI sur le LAN filaire (`http://192.168.8.1:8080/cgi-bin/luci/` → *System → Backup / Flash Firmware → Restore backup*), importer l'archive vérifiée après accord explicite.
3. Après redémarrage, recontrôler `.\Preflight.ps1`, l'interface GL.iNet (`http://192.168.8.1/`), `vlan_wan` (`eth0.2`), `br-lan` (`192.168.8.1`), `sta1`, `wgclient1`, `dnsmasq` et le pare-feu.

---

## 5. Bilan de qualification exécutée — v2.0

- **Endurance matérielle** : passe de ~20,5 min sur GL-SFT1200 stock (RSS stable à `2 276 kB`, `-Mode Restart` **GO**, 0 crash `procd`, 0 secret dans les journaux).
- **Écarts identifiés puis corrigés avant publication v2.0** :
  - **Isolation VLAN / routage GL `kmwan`** : `rt_unifi_v*` passées en priorité `5500` avec interface entrante `in` (`iif br-unifi_v<vid>`) devant la règle `6000` de GL `kmwan`, et ajout de la règle pare-feu `Block-unifi_v*-Private192` (`192.168.0.0/16` `REJECT`) avant les forwardings `wgclient1`/`wan`.
  - **Visibilité panne WireGuard dans LuCI** : `travel.snapshot` expose `vpn: "down"` quand `wg_up=false`, et LuCI affiche `WG Down` / `VPN Down` (ou `WG Unverified` si `wg_up=true` sans handshake prouvé) au lieu de retomber sur `Healthy`.
- **Verdict re-vérification live (v2.0)** : **GO** — installation et migrations idempotentes confirmées (`RT_RULES_MIGRATED`, `FW_PRIV_MIGRATED`, 11 modules Lua, permissions `0700`/`0600`), `ip rule 5500` avant `6000`, coupure WireGuard réversible fail-closed (`blackhole` / `EINVAL`) avec reprise handshake en ~3 s et 0 règle temporaire résiduelle, rendu LuCI validé sur tous les états (`Healthy`, `Stale`, `WG Down`, `WG Unverified`).
- **Limites constatées (non extrapolées)** : lors de la fenêtre post-purge conntrack de 45 s en coupure WireGuard, les clients IoT de test étaient en état voisin `FAILED` (0 fuite WAN observée ; test client actif sur SSID isolé laissé optionnel), et l'état `WG Unverified` (`wg_up=true` + `vpn=unknown`) a été validé dans Node.js sur payload synthétique (`netifd` resté down durant la fenêtre de 60 s).
