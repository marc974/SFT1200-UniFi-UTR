# SFT1200-UniFi-UTR

Turn a stock **GL.iNet Opal (GL-SFT1200)** (GL.iNet 4.8.3 / OpenWrt 18.06 — **no custom firmware flash**, **no C packages**) into a **UniFi Network–adoptable travel router** with a UTR-like experience over WireGuard full-tunnel, **without modifying your UniFi controller or gateway**.

> **Detailed French documentation**: [INSTALL-OPAL-UTR.md](INSTALL-OPAL-UTR.md) (installation & usage guide) · [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md) (hardware qualification protocol & v2.0 report)

---

## Key Features

- **Pure-Lua 5.1 UniFi Inform Agent**: speaks the binary `TNBU` inform protocol with pure-Lua **AES-128-CBC** (initial adoption) and automatic upgrade to **AES-128-GCM** (post-adoption), plus zlib decompression via `inflate.lua` (from [yesrab/openUF](https://github.com/yesrab/openUF)).
- **Strict Guardrail Filter**: pins the controller `inform_url`, blocks authkey rotation and GCM downgrade, refuses destructive controller commands (`reboot`, `upgrade`, `setdefault`, `cmd:*`), and protects WAN/LAN/SSH/Dropbear/GL.iNet settings from untrusted `system_cfg` mutations.
- **Automatic Home / Travel Failover (`auto` mode)**: `opal_run.lua` detects whether the UniFi controller is reachable directly on the local WAN (`eth0.2` / main routing table) or must traverse the WireGuard full-tunnel (`wgclient1`, routing table `1001`), backed by an `iface` hotplug hook and passive **Travel & WireGuard Diagnostics**. Note that this automatic `LAN <-> wgclient1` failover applies to the **agent's own controller transport**; isolated VLAN client traffic (`rt_unifi_v*`) remains pinned to table `1001`.
- **Wi-Fi SSID & Isolated VLAN Synchronization**: parses UniFi `system_cfg` SSIDs and VLANs onto the SiFlower radios (`default_radio0/1` + suffixed `unifi_v<vid>_r[01]*` VAPs) while preserving GL.iNet's `sta1` repeater. Isolated VLANs (`unifi_v*`) are policy-routed into WireGuard (`rt_unifi_v*` at priority `5500` with `in` interface matching, ahead of GL `kmwan`'s priority `6000` rule), rely on GL.iNet table `1001`'s `blackhole default proto static metric 254` for fail-closed behavior (with `fwd_*_wan` present as a fallback only if WireGuard is disabled), and are isolated by firewall rules (`Block-unifi_v*-HomeLAN`, `Block-unifi_v*-OpalLAN`, `Block-unifi_v*-Private192`).
- **Hardware 802.1Q Switch Port Synchronization (`switch0`)**: maps UniFi Port Manager native and tagged VLANs onto `LAN 1` (`swport 1`) and `LAN 2` (`swport 2`) on `sfax8_eswitch`, with **VLAN 1 native anti-lockout** (refuses any plan removing untagged VLAN 1 from both LAN ports) and automatic **VLAN 2 → 102 hardware remapping** to preserve `vlan_wan` (`swport 0` / `eth0.2`).
- **LuCI Dashboard (`Services → UniFi UTR`)**: live status badges (`Healthy` / `Stale` / `WG Down` / `WG Unverified` / `VPN Down`), adoption/GCM state, active route, *Travel & WireGuard Diagnostics*, VAP and wired/wireless client counters, redacted logs, and Start/Stop/Restart controls.
- **Best-Effort Reversible Uninstall**: `Install-OpalService.ps1 -Mode Uninstall` stops and removes all agent, hotplug, and LuCI files, cleans up `unifi_v*` / `sw_unifi_v*` / `rt_unifi_v*` UCI sections, and performs a **best-effort** restoration of the automatic `preinstall-uci` snapshot (`vlan_lan.ports`, `default_radio0`, `default_radio1`) with post-commit verification and three mutually exclusive outcomes: complete (`PREINSTALL_SNAPSHOT_REMOVED` + `UNINSTALLED_OK`, exit `0`), partial (`UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED`, no `UNINSTALLED_OK`, exit `34`), or hard failure (`UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED`, exit `30`/`31`/`33`). Mandatory post-uninstall checks apply, and the full LuCI backup archive remains the authoritative rollback reference.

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
- **Pre-existing UniFi gateway WireGuard server & firewall rule**: to keep the UniFi side completely unmodified during deployment, your UniFi gateway must **already** have its WireGuard server active (e.g., UDP `51820`) and a firewall rule allowing the WireGuard subnet to reach TCP `8080` (`/inform`) on the controller.
- **WireGuard client (`wgclient1`)** configured in the GL.iNet UI pointing to your UniFi gateway's WireGuard server (full-tunnel `0.0.0.0/0`, `PersistentKeepalive = 25`), relying on GL.iNet table `1001` (`blackhole default proto static metric 254`).
- **Windows workstation** connected directly via Ethernet to an Opal LAN port (`192.168.8.0/24`), with OpenSSH (`ssh.exe`, `ssh-keygen.exe`, `ssh-keyscan.exe`), PowerShell 5.1/7, and **Python >= 3.9** (uses `str.removeprefix()`).

### 2. Fetch the `inflate.lua` Dependency (openUF)
Controller `setparam` replies are zlib-compressed. Fetch `openuf/inflate.lua` from [yesrab/openUF](https://github.com/yesrab/openUF) pinned to commit `21505ccca65862301915c084b91b7e8078691d45` (git blob `37ae19d4f9df63e1ef343a34c9100189b7ede01b`):

```powershell
New-Item -ItemType Directory -Force -Path .\refs\openUF\openuf | Out-Null
Invoke-WebRequest `
  -Uri "https://raw.githubusercontent.com/yesrab/openUF/21505ccca65862301915c084b91b7e8078691d45/openuf/inflate.lua" `
  -OutFile ".\refs\openUF\openuf\inflate.lua"
```
*(`refs/` is git-ignored. `test_agent.py` requires the exact path `refs\openUF\openuf\inflate.lua`; the root `inflate.lua` fallback is supported by `Install-OpalService.ps1` only.)*

### 3. Back Up Your Opal & Verify the Archive
Export a full backup from LuCI (*System → Backup / Flash Firmware → Generate archive*) to a safe folder **outside** this repository, then verify its integrity and extract the Dropbear SSH host key fingerprint:

```powershell
# Compute the backup SHA-256
(Get-FileHash "C:\path\to\backup-GL-SFT1200.tar.gz" -Algorithm SHA256).Hash

# Validate UCI configs in memory and print the Dropbear RSA SHA256 fingerprint
python -B verify_backup.py "C:\path\to\backup-GL-SFT1200.tar.gz"
```

### 4. Prepare Dedicated Local SSH Keys & `known_hosts`
Create a dedicated local SSH directory outside the repository, restricted to your Windows user account (check NTFS ACLs with `icacls "$sshDir"` so no other local user has read access):

```powershell
$sshDir = "$env:LOCALAPPDATA\SFT1200-UniFi-UTR\SSH"
New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
icacls "$sshDir"

# 1. Generate a passphrase-less RSA 3072 client key (portable across PS 5.1 & PS 7:
#    press Enter twice when prompted for a passphrase — required for BatchMode=yes)
ssh-keygen -t rsa -b 3072 -C "opal-unifi-admin" -f "$sshDir\opal"

# 2. Extract client_key_pin (SHA256:... field for opal.local.json)
ssh-keygen -lf "$sshDir\opal.pub"

# 3. Fetch the Opal Dropbear host public key and write known_hosts ONLY after an
#    automatic, fail-closed SHA256:... fingerprint match against verify_backup.py
$backupPath  = "C:\path\to\backup-GL-SFT1200.tar.gz"
$expectedPin = (python -B verify_backup.py $backupPath).Trim()
if (-not $expectedPin.StartsWith('SHA256:')) { throw "Unexpected pin format: $expectedPin" }

$tmpScan = "$sshDir\host_scan.tmp"
$scanLines = @(ssh-keyscan -t ssh-rsa 192.168.8.1 2>$null | Where-Object { $_ -and $_ -notmatch '^\s*#' })
if ($scanLines.Count -ne 1) { throw "Expected 1 ssh-rsa host key line, got $($scanLines.Count)" }
Set-Content -Encoding ascii -Path $tmpScan -Value $scanLines[0]
$scannedPin = ((ssh-keygen.exe -lf $tmpScan) -split '\s+')[1]
if ($scannedPin -cne $expectedPin) {
    Remove-Item -Force -ErrorAction SilentlyContinue $tmpScan
    throw "Host key fingerprint mismatch: scanned=$scannedPin expected=$expectedPin"
}
Move-Item -Force $tmpScan "$sshDir\known_hosts"
```

> **Important distinctions & security scope:**
> - `host_key_pin` in `opal.local.json` is the `SHA256:...` **fingerprint**, whereas `known_hosts` stores the **full OpenSSH host-key line** (`192.168.8.1 ssh-rsa AAAA...`).
> - The `command="..."` option installed by `Opal-Access.ps1` pins the source/destination LAN IPs and disables PTY and port/agent/X11 forwarding, but it still executes commands piped to `sh -s` as `root` from the authorized LAN IP — it is **not** a command allowlist. Protect `$sshDir\opal` accordingly.

### 5. Configure `opal.local.json`
Copy the template and fill in your local values (`opal.local.json` is git-ignored):

```powershell
Copy-Item opal.local.json.example opal.local.json
```

> **Which tools read `opal.local.json`?** Only `Install-OpalService.ps1` and `Opal-Access.ps1` read `opal.local.json`. `Preflight.ps1` checks the direct `192.168.8.0/24 → 192.168.8.1` route directly, and `verify_backup.py` takes the `.tar.gz` archive path as a CLI argument.

Edit `opal.local.json` (use Windows environment variables `%LOCALAPPDATA%` / `%USERPROFILE%`, **not** `$HOME`, with `\\` escaping in JSON):
- `host_key_pin`: `SHA256:...` output from `verify_backup.py` (matching `known_hosts`).
- `client_key_pin`: `SHA256:...` output from `ssh-keygen -lf "$env:LOCALAPPDATA\SFT1200-UniFi-UTR\SSH\opal.pub"`.
- `lan_source_ip`: your workstation's Ethernet IP on the Opal LAN (e.g. `192.168.8.100`).
- `opal_lan_ip`: Opal LAN IP (default `192.168.8.1`).
- `ssh_dir`: local directory holding `opal`, `opal.pub`, and `known_hosts`, e.g. `"%LOCALAPPDATA%\\SFT1200-UniFi-UTR\\SSH"`.
- `key_comment`: SSH key comment (default `opal-unifi-admin`).
- `backup_path` & `backup_sha256`: path and SHA-256 of your verified LuCI backup archive.
- `controller_ip`: UniFi Network controller IP (default `10.0.0.1`).
- `wlan_id`: optional UniFi WLAN UUID (`8..64` hex/hyphen characters; leave `""` to auto-extract from `setparam`).

*(Note on reinstallations: running `Install-OpalService.ps1 -Mode Install` over an existing installation preserves any `controller_ip` and `wlan_id` already present in `/etc/config/opal_unifi`.)*

### 6. Run Offline Tests (Optional)
No router or network access is performed. Install the offline test dependencies first (requires Python >= 3.9, plus Node.js and Git Bash for JS/shell static checks):

```powershell
python -m pip install cryptography
python -m pip install --target .deps "lupa==2.9"
```

Then run all three offline suites (with `inflate.lua` at `refs\openUF\openuf\inflate.lua`):

```powershell
.\Preflight.ps1 -SelfTest
python -B test_agent.py -v
python -B -c "import sys; from pathlib import Path; sys.path.insert(0, '.deps'); from lupa.lua51 import LuaRuntime; LuaRuntime().execute(Path('test_travel.lua').read_text(encoding='utf8'))"
```

Expected outputs:
- `Preflight.ps1 -SelfTest` → `OK - 9 tests locaux, aucun acces reseau.`
- `test_agent.py -v` → `Ran 49 tests ... OK` (0 skipped when Node.js, Git Bash, and PowerShell are installed)
- `test_travel.lua` → `OK - 42 passive travel cases, Lua 5.1`

### 7. Install Dedicated SSH Key & Deploy the Agent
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
*(Both `-Mode Install` and `-Mode Status` run a read-only check on GL.iNet routing table `1001` and report `TABLE1001_BLACKHOLE_OK`, or `TABLE1001_BLACKHOLE_MISSING_WARN` with a PowerShell warning if `blackhole default` is absent.)*

### 8. Adopt in UniFi Network
1. Open **UniFi Network → UniFi Devices** — the Opal appears as **`AC IW`** (`U7IW`, `6.8.2`, *Click to Adopt*).
2. Click **Adopt**. Within ~15 seconds it upgrades to **AES-128-GCM**, persists `/etc/opal-unifi/state.json` (`0600`), syncs SSIDs/VLANs, and reports Wi-Fi and wired clients.
3. To manage `LAN 1` / `LAN 2` VLANs, enable **Port VLAN** under *Devices → AC IW → Settings*.
4. Monitor locally via LuCI at `http://192.168.8.1:8080/cgi-bin/luci/admin/services/opal_unifi` (**Services → UniFi UTR**).

### 9. Best-Effort Uninstall & Rollback
```powershell
.\Install-OpalService.ps1 -Mode Uninstall
```
`-Mode Uninstall` stops the agent, attempts to remove all service/code/LuCI files and `unifi_v*` / `sw_unifi_v*` / `rt_unifi_v*` UCI sections, and performs a **global pre-validation** of the entire `/etc/opal-unifi/preinstall-uci` snapshot (`manifest_complete=1`, `md5:bytes` digests, `vlan_lan_ports`, `default_radio0.uci`, and `default_radio1.uci`) **before mutating `vlan_lan.ports` or either Wi-Fi radio**, with three strictly mutually exclusive outcomes:
1. **Complete verified uninstall** (`AFTER_OK`, `PREINSTALL_SNAPSHOT_REMOVED`, `UNINSTALLED_OK`, exit `0`): requires a valid `preinstall-uci/manifest` with intact digests and every captured snapshot verified cleanly; `/etc/opal-unifi` is removed.
2. **Partial uninstall** (`AFTER_OK`, `UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED`, **no** `UNINSTALLED_OK`, exit `34`). PowerShell reports an error and preserves any remaining snapshot files in `/etc/opal-unifi/preinstall-uci`. Check the actual UCI values before manual recovery.
   - **Pre-validation fails** (11 of 15 offline partial cases). The installer skips restoration entirely. It writes nothing to `network.vlan_lan.ports`, `wireless.default_radio0` or `wireless.default_radio1`. Cleanup of agent-managed sections still runs.
   - **Pre-validation passes** (4 of 15). Restoration is best effort. A later cleanup or verification error can return `34` after some or all writes have succeeded. In `snapshot_mismatch` (`mismatch_ports=True`), the simulated port readback differs even though the ports and both radios have already been restored.
3. **Failure requiring manual restore** (`exit 30` before, `STILL_RUNNING` + `UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED` `exit 33`, or `UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED` `exit 31`).

Always run the post-uninstall checks in [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md); your verified LuCI backup archive remains the authoritative rollback reference. Then remove the device in UniFi Network (*UniFi Devices → Remove*), and optionally revoke the dedicated SSH key with `.\Opal-Access.ps1 -Mode Remove`.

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
| `Preflight.ps1` | Direct-LAN (`192.168.8.0/24 → 192.168.8.1`) & TCP 22 route preflight checker (`-SelfTest` offline mode; does not read `opal.local.json`) |
| `verify_backup.py` | In-memory LuCI `.tar.gz` backup validator & Dropbear host-key fingerprint extractor (takes archive path as CLI argument; does not read `opal.local.json`) |
| `opal.local.json.example` | Configuration template for local Windows tooling |
| `test_agent.py`, `test_travel.lua` | Offline unit, regression, ES5 UI, and static shell/PowerShell test suites |

---

## Known Limitations & Technical Transparency

- **Why the `U7IW` profile instead of `UTREA06` / UniFi Teleport?**
  Official UniFi Travel Router (`UTREA06`) adoption relies on Ubiquiti's cloud-authenticated Teleport tunnel rather than the local L3 `inform` protocol. Using the `U7IW` (UniFi AC In-Wall) profile provides native UniFi Network L3 adoption, Wi-Fi SSID/VLAN provisioning, and 2-LAN + 1-WAN Port Manager support while running standard WireGuard full-tunnel directly to your own gateway.
- **Switch port link speed is read-only**: the stock `sfax8_eswitch` kernel driver exposes port link negotiation as read-only; keep *Auto Negotiate Link Speed* enabled in UniFi Port Manager.
- **Backup prerequisite**: `Install-OpalService.ps1 -Mode Install` intentionally refuses to proceed without a verified SHA-256 backup archive configured in `opal.local.json`.
- **Default supported topology & firewall subnets**: `wifi_sync.lua` targets the default Opal LAN (`192.168.8.0/24`), home LAN (`10.0.0.0/24`), and inter-VLAN `192.168.0.0/16` block rules; these subnets are **not** automatically rewritten from `opal.local.json`.
- **Fail-closed dependency & routing split**: isolated VLAN fail-closed behavior relies on GL.iNet table `1001`'s `blackhole default proto static metric 254` (with `fwd_*_wan` present as fallback if WireGuard is disabled). In `transport_mode='auto'`, only the agent's own controller transport (`opal_run.lua`) fails over between direct LAN/main route and `wgclient1`, while isolated VLAN clients (`rt_unifi_v*`) remain pinned to table `1001`.
- **Hardware qualification transparency**: during the 45 s post-conntrack-purge WireGuard outage window, IoT test clients did not re-associate (`FAILED` neighbor state; zero WAN leak observed), and the `WG Unverified` (`wg_up=true` + `vpn=unknown`) LuCI state was validated in Node.js on a synthetic payload. See [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md) for full details.
- **External `inflate.lua` dependency**: not vendored in this repository; must be fetched from [yesrab/openUF](https://github.com/yesrab/openUF) (`21505ccca65862301915c084b91b7e8078691d45`) before installation or offline test execution.

---

## Further Reading (French)

- [INSTALL-OPAL-UTR.md](INSTALL-OPAL-UTR.md) — Step-by-step installation, UniFi adoption, travel mode, and uninstall guide.
- [QUALIFICATION-OPAL-V2.md](QUALIFICATION-OPAL-V2.md) — Hardware qualification checklist, rollback procedures, and v2.0 qualification summary.
