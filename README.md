# SFT1200-UniFi-UTR

Turn a stock **GL.iNet Opal (GL-SFT1200)** (GL.iNet 4.8.3 / OpenWrt 18.06 — **no custom firmware flash**, **no C packages**) into a **UniFi Network–adoptable travel router** with a UTR-like experience over WireGuard full-tunnel, **without modifying your UniFi controller or gateway**.

> **Detailed French documentation**: [INSTALL-OPAL-UTR.md](INSTALL-OPAL-UTR.md) (installation & usage guide) · [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md) (hardware qualification protocol & v2.0 report)

---

## Key Features

- **Pure-Lua 5.1 UniFi Inform Agent**: speaks the binary `TNBU` inform protocol with pure-Lua **AES-128-CBC** (initial adoption) and automatic upgrade to **AES-128-GCM** (post-adoption), plus zlib decompression via `inflate.lua` (from openUF).
- **Strict Guardrail Filter**: pins the controller `inform_url`, blocks authkey rotation and GCM downgrade, refuses destructive controller commands (`reboot`, `upgrade`, `setdefault`, `cmd:*`), and protects WAN/LAN/SSH/Dropbear/GL.iNet settings from untrusted `system_cfg` mutations.
- **Automatic Home / Travel Failover (`auto` mode)**: detects whether the UniFi controller is reachable directly on the local WAN (`eth0.2`) or must traverse the WireGuard full-tunnel (`wgclient1`, routing table `1001`), backed by an `iface` hotplug hook and passive **Travel & WireGuard Diagnostics**.
- **Wi-Fi SSID & Isolated VLAN Synchronization**: parses UniFi `system_cfg` SSIDs and VLANs onto the SiFlower radios (`default_radio0/1` + suffixed `unifi_v<vid>_r[01]*` VAPs) while preserving GL.iNet's `sta1` repeater. Isolated VLANs (`unifi_v*`) are policy-routed into WireGuard (`rt_unifi_v*` at priority `5500` with `in` interface matching, ahead of GL `kmwan`'s priority `6000` rule), fail-closed via `blackhole`, and isolated by firewall rules (`Block-unifi_v*-HomeLAN`, `Block-unifi_v*-OpalLAN`, `Block-unifi_v*-Private192`).
- **Hardware 802.1Q Switch Port Synchronization (`switch0`)**: maps UniFi Port Manager native and tagged VLANs onto `LAN 1` (`swport 1`) and `LAN 2` (`swport 2`) on `sfax8_eswitch`, with **VLAN 1 native anti-lockout** (refuses any plan removing untagged VLAN 1 from both LAN ports) and automatic **VLAN 2 → 102 hardware remapping** to preserve `vlan_wan` (`swport 0` / `eth0.2`).
- **LuCI Dashboard (`Services → UniFi UTR`)**: live status badges (`Healthy` / `Stale` / `WG Down` / `WG Unverified` / `VPN Down`), adoption/GCM state, active route, *Travel & WireGuard Diagnostics*, VAP and wired/wireless client counters, redacted logs, and Start/Stop/Restart controls.
- **Clean, Reversible Uninstall**: `Install-OpalService.ps1 -Mode Uninstall` stops and removes all agent, hotplug, and LuCI files, cleans up `unifi_v*` / `sw_unifi_v*` UCI sections, and restores the automatic `preinstall-uci` snapshot (`vlan_lan.ports`, `default_radio0`, `default_radio1`).

---

## Architecture

```mermaid
flowchart LR
    subgraph Opal["GL.iNet Opal (GL-SFT1200 — Stock Firmware)"]
        Agent["opal_run.lua + agent.lua<br/>(Pure Lua 5.1, AES-128-CBC/GCM)"]
        Sync["wifi_sync.lua & port_sync.lua<br/>(SiFlower Radios + switch0 802.1Q)"]
        Travel["travel.lua + 99-opal-unifi.hotplug<br/>(Auto LAN <-> wgclient1 + Diagnostics)"]
        LuCI["LuCI UI (Services -> UniFi UTR)<br/>Healthy / Stale / WG Down / WG Unverified"]
        VLANs["Isolated VLANs (unifi_v*)<br/>ip rule prio 5500 -> table 1001<br/>Fail-closed blackhole + Private192 REJECT"]
        Agent --> Sync
        Agent --> Travel
        Agent --> LuCI
        Sync --> VLANs
    end

    subgraph Transport["Uplink / Transport"]
        LAN["Direct Home WAN (eth0.2)"]
        WG["WireGuard Full-Tunnel (wgclient1, table 1001)"]
    end

    subgraph Home["Home Network (Unmodified)"]
        Ctrl["UniFi Network Controller<br/>(TCP 8080 /inform)"]
        GW["UniFi Cloud Gateway<br/>(WireGuard Server UDP 51820)"]
    end

    Travel -- "Home" --> LAN
    Travel -- "Travel" --> WG
    LAN --> Ctrl
    WG --> GW
    GW --> Ctrl
```

---

## Quick Start

### 1. Prerequisites
- **GL.iNet Opal (GL-SFT1200)** running stock GL.iNet 4.8.3 / OpenWrt 18.06 in router mode (`br-lan` on `192.168.8.1/24`, `vlan_wan` on `eth0.2`).
- **WireGuard client (`wgclient1`)** configured in the GL.iNet UI pointing to your UniFi gateway's WireGuard server (full-tunnel `0.0.0.0/0`, `PersistentKeepalive = 25`), plus a firewall rule on your UniFi gateway allowing the WireGuard subnet to reach TCP `8080` on the controller.
- **Windows workstation** connected directly via Ethernet to an Opal LAN port (`192.168.8.0/24`), with OpenSSH (`ssh.exe`, `ssh-keygen.exe`), PowerShell 5.1/7, and Python 3.

### 2. Fetch the `inflate.lua` Dependency (openUF)
Controller `setparam` replies are zlib-compressed. Place `inflate.lua` from [openUF](https://github.com/openUF/openUF) at:

```text
refs/openUF/openuf/inflate.lua
```
*(or directly at `inflate.lua` in the repository root; `refs/` is git-ignored).*

### 3. Back Up Your Opal & Verify the Archive
Export a full backup from LuCI (*System → Backup / Flash Firmware → Generate archive*) to a safe folder **outside** this repository, then verify its integrity and extract the Dropbear SSH host key fingerprint:

```powershell
# Compute the backup SHA-256
(Get-FileHash "C:\path\to\backup-GL-SFT1200.tar.gz" -Algorithm SHA256).Hash

# Validate UCI configs in memory and print the Dropbear RSA SHA256 fingerprint
python -B verify_backup.py "C:\path\to\backup-GL-SFT1200.tar.gz"
```

### 4. Configure `opal.local.json`
Copy the template and fill in your local values (`opal.local.json` is git-ignored):

```powershell
Copy-Item opal.local.json.example opal.local.json
```

Edit `opal.local.json`:
- `host_key_pin`: `SHA256:...` output from `verify_backup.py` (and matching your local `known_hosts`).
- `client_key_pin`: `SHA256:...` of your dedicated RSA client public key (`opal.pub`) generated with `ssh-keygen -t rsa -b 3072 -C "opal-unifi-admin" -f "$env:LOCALAPPDATA\SFT1200-UniFi\SSH\opal"`.
- `lan_source_ip`: your workstation's Ethernet IP on the Opal LAN (e.g. `192.168.8.100`).
- `opal_lan_ip`: Opal LAN IP (default `192.168.8.1`).
- `ssh_dir`: local directory holding `opal`, `opal.pub`, and `known_hosts` (supports `%LOCALAPPDATA%` expansion).
- `key_comment`: SSH key comment (default `opal-unifi-admin`).
- `backup_path` & `backup_sha256`: path and SHA-256 of your verified LuCI backup archive.
- `controller_ip`: UniFi Network controller IP (default `10.0.0.1`).
- `wlan_id`: optional UniFi WLAN UUID (leave `""` to auto-extract from `setparam`).

### 5. Run Offline Tests (Optional)
No router or network access is performed:

```powershell
.\Preflight.ps1 -SelfTest
python -B test_agent.py -v
```

*(Running `test_agent.py` and `test_travel.lua` requires Python `cryptography`, `lupa` Lua 5.1 bindings in `.deps/`, `inflate.lua` in `refs/openUF/openuf/`, and optionally `node` + Git `bash` for static UI/shell checks.)*

### 6. Install Dedicated SSH Key & Deploy the Agent
```powershell
# Verify direct LAN route (no SSH login)
.\Preflight.ps1

# Install the pinned, command-restricted SSH key on the Opal
.\Opal-Access.ps1 -Mode Install
.\Opal-Access.ps1 -Mode Check

# Deploy the 11 Lua modules, procd service, hotplug hook, and LuCI UI
.\Install-OpalService.ps1 -Mode Install
.\Install-OpalService.ps1 -Mode Status
```

### 7. Adopt in UniFi Network
1. Open **UniFi Network → UniFi Devices** — the Opal appears as **`AC IW`** (`U7IW`, `6.8.2`, *Click to Adopt*).
2. Click **Adopt**. Within ~15 seconds it upgrades to **AES-128-GCM**, persists `/etc/opal-unifi/state.json` (`0600`), syncs SSIDs/VLANs, and reports Wi-Fi and wired clients.
3. To manage `LAN 1` / `LAN 2` VLANs, enable **Port VLAN** under *Devices → AC IW → Settings*.
4. Monitor locally via LuCI at `http://192.168.8.1:8080/cgi-bin/luci/admin/services/opal_unifi` (**Services → UniFi UTR**).

### 8. Clean Uninstall
```powershell
.\Install-OpalService.ps1 -Mode Uninstall
```
Then remove the device in UniFi Network (*UniFi Devices → Remove*), and optionally revoke the dedicated SSH key with `.\Opal-Access.ps1 -Mode Remove`.

---

## Repository Structure & Modules

| File | Role |
|---|---|
| `crypto_pure.lua` | Pure-Lua 5.1 AES-128-CBC, AES-128-GCM, and `TNBU` packet encoder/decoder |
| `agent.lua` | UniFi inform state machine, strict command/config guardrail filter, backoff |
| `opal.lua` | Device profile definitions (`U7IW` default, `U7HD`, `U6IW`) & hardware metadata |
| `opal_run.lua` | Main `procd` daemon loop, `/proc` telemetry sampling, transport selection |
| `travel.lua` | Passive *Home / Travel / WireGuard* state & handshake age evaluator |
| `state_store.lua` | Atomic `0600` persistence for `/etc/opal-unifi/state.json` |
| `wifi_collect.lua` | Collects SiFlower VAPs & `iw` station metrics for UniFi `vap_table` |
| `port_collect.lua` | Collects `switch0` link state & wired LAN clients for UniFi `port_table` |
| `wifi_sync.lua` | Synchronizes UniFi SSIDs, isolated VLANs (`rt_unifi_v*` prio `5500`, `Private192` REJECT) |
| `port_sync.lua` | Synchronizes `switch0` 802.1Q ports with VLAN 1 anti-lockout & VLAN 2 → 102 remap |
| `service/opal-unifi.init` | OpenWrt `procd` init script (`START=99`, auto-respawn) |
| `service/99-opal-unifi.hotplug` | Restarts `wgclient1` automatically when an uplink interface comes up |
| `service/opal_unifi.uci` | Default UCI configuration template (`/etc/config/opal_unifi`) |
| `luci/controller/opal_unifi.lua` | LuCI menu entry & JSON status/action RPC endpoints |
| `luci/model/cbi/opal_unifi.lua` | LuCI CBI Settings form (*Services → UniFi UTR → Settings*) |
| `luci/view/opal_unifi/status.htm` | ES5 LuCI Overview dashboard with live badges & redacted logs |
| `Install-OpalService.ps1` | Windows deployer (`Install`, `Status`, `Logs`, `Restart`, `Uninstall`) via `opal.local.json` |
| `Opal-Access.ps1` | Pinned SSH key manager (`Install`, `Check`, `Inspect`, `Remove`) via `opal.local.json` |
| `Preflight.ps1` | Direct-LAN & TCP 22 route preflight checker (`-SelfTest` offline mode) |
| `verify_backup.py` | In-memory LuCI `.tar.gz` backup validator & Dropbear host-key fingerprint extractor |
| `opal.local.json.example` | Configuration template for local Windows tooling |
| `test_agent.py`, `test_travel.lua` | Offline unit, regression, ES5 UI, and static shell/PowerShell test suites |

---

## Known Limitations & Technical Transparency

- **Why the `U7IW` profile instead of `UTREA06` / UniFi Teleport?**
  Official UniFi Travel Router (`UTREA06`) adoption relies on Ubiquiti's cloud-authenticated Teleport tunnel rather than the local L3 `inform` protocol. Using the `U7IW` (UniFi AC In-Wall) profile provides native UniFi Network L3 adoption, Wi-Fi SSID/VLAN provisioning, and 2-LAN + 1-WAN Port Manager support while running standard WireGuard full-tunnel directly to your own gateway.
- **Switch port link speed is read-only**: the stock `sfax8_eswitch` kernel driver exposes port link negotiation as read-only; keep *Auto Negotiate Link Speed* enabled in UniFi Port Manager.
- **Backup prerequisite**: `Install-OpalService.ps1 -Mode Install` intentionally refuses to proceed without a verified SHA-256 backup archive configured in `opal.local.json`.
- **External `inflate.lua` dependency**: not vendored in this repository; must be provided from openUF before installation or offline test execution.

---

## Further Reading (French)

- [INSTALL-OPAL-UTR.md](INSTALL-OPAL-UTR.md) — Step-by-step installation, UniFi adoption, travel mode, and uninstall guide.
- [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md) — Hardware qualification checklist, rollback procedures, and v2.0 qualification summary.
