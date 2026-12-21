param(
    [ValidateSet('Install','Status','Logs','Restart','Uninstall')] [string]$Mode = 'Status',
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'opal.local.json')
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Config file not found: '$ConfigPath'. Copy 'opal.local.json.example' to 'opal.local.json' and fill in your local values."
}
$cfg = Get-Content -Raw -LiteralPath $ConfigPath | ConvertFrom-Json

function Get-RequiredConfigValue {
    param([object]$Config, [string]$Name)
    $val = [string]$Config.$Name
    if ([string]::IsNullOrWhiteSpace($val) -or $val -match 'REPLACE_WITH_') {
        throw "Invalid or placeholder config value '$Name' in '$ConfigPath'."
    }
    return $val.Trim()
}

function Assert-IPv4 {
    param([string]$Value, [string]$Name)
    if ($Value -notmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}$') {
        throw "Invalid IPv4 address for '$Name': '$Value'."
    }
    foreach ($part in $Value.Split('.')) {
        if ($part -notmatch '^(0|[1-9][0-9]*)$' -or [int]$part -lt 0 -or [int]$part -gt 255) {
            throw "Invalid IPv4 address for '$Name': '$Value'."
        }
    }
}

$pin          = Get-RequiredConfigValue $cfg 'host_key_pin'
$clientPin    = Get-RequiredConfigValue $cfg 'client_key_pin'
$lanSourceIp  = Get-RequiredConfigValue $cfg 'lan_source_ip'
$sshDirRaw    = Get-RequiredConfigValue $cfg 'ssh_dir'
$dir          = [Environment]::ExpandEnvironmentVariables($sshDirRaw)

$opalLanIp    = if ([string]::IsNullOrWhiteSpace([string]$cfg.opal_lan_ip)) { '192.168.8.1' } else { ([string]$cfg.opal_lan_ip).Trim() }
$controllerIp = if ([string]::IsNullOrWhiteSpace([string]$cfg.controller_ip)) { '10.0.0.1' } else { ([string]$cfg.controller_ip).Trim() }
$wlanId       = if ($null -eq $cfg.wlan_id) { '' } else { ([string]$cfg.wlan_id).Trim() }

Assert-IPv4 $lanSourceIp 'lan_source_ip'
Assert-IPv4 $opalLanIp 'opal_lan_ip'
Assert-IPv4 $controllerIp 'controller_ip'
if ($wlanId -ne '' -and ($wlanId -match 'REPLACE_WITH_' -or $wlanId.Length -lt 8 -or $wlanId.Length -gt 64 -or $wlanId -cnotmatch '^[0-9a-fA-F-]+$')) {
    throw "Invalid optional 'wlan_id' in '$ConfigPath': must be empty or 8..64 hex/hyphen characters matching ^[0-9a-fA-F-]+$."
}

if (((ssh-keygen.exe -lf "$dir\known_hosts") -split ' ')[1] -cne $pin) { throw 'Host pin mismatch' }
if (((ssh-keygen.exe -lf "$dir\opal.pub") -split ' ')[1] -cne $clientPin) { throw 'Key mismatch' }

$sshOpts = @(
    '-F','NUL','-T','-b',$lanSourceIp,
    '-i',"$dir\opal",'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
    '-o','HostKeyAlgorithms=+ssh-rsa','-o','PubkeyAcceptedAlgorithms=+ssh-rsa',
    '-o','PreferredAuthentications=publickey',
    '-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$dir\known_hosts",
    '-o','GlobalKnownHostsFile=NUL','-o','UpdateHostKeys=no',
    '-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ConnectTimeout=7'
)

$header = @'
set -eu
cat /tmp/sysinfo/model /tmp/sysinfo/board_name 2>/dev/null | grep -Eiq '(^|[^[:alnum:]])sft-?1200([^[:alnum:]]|$)' || exit 20
set -- $SSH_CONNECTION
test "$1" = __LAN_SOURCE_IP__ && test "$3" = __OPAL_LAN_IP__ || exit 21
echo OPAL_LAN_OK

check_router() {
    test -d /sys/class/net/br-lan/brif/eth0.1 || return 1
    ip -4 route get __CONTROLLER_IP__ >/dev/null 2>&1 || return 1
    pidof dnsmasq >/dev/null || return 1
    pidof uhttpd >/dev/null || return 1
    iptables -t nat -S POSTROUTING | grep -q 'MASQUERADE\|zone_wan_postrouting' || return 1
    return 0
}

check_table1001_blackhole() {
    if ip -4 route show table 1001 2>/dev/null | grep -q '^blackhole default'; then
        echo TABLE1001_BLACKHOLE_OK
    else
        echo TABLE1001_BLACKHOLE_MISSING_WARN
    fi
}

snapshot_digest() {
    _f=$1
    [ -f "$_f" ] || return 1
    _md5=$(md5sum < "$_f" 2>/dev/null | awk '{print $1}') || return 1
    _sz=$(wc -c < "$_f" 2>/dev/null | awk '{print $1}') || return 1
    case "$_md5" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
        *) return 1 ;;
    esac
    case "$_sz" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    printf '%s:%s' "$_md5" "$_sz"
}
'@
$header = $header.
    Replace('__LAN_SOURCE_IP__', $lanSourceIp).
    Replace('__OPAL_LAN_IP__', $opalLanIp).
    Replace('__CONTROLLER_IP__', $controllerIp)

$sb = [Text.StringBuilder]::new()
[void]$sb.AppendLine($header)

if ($Mode -eq 'Install') {
    $backupRaw    = Get-RequiredConfigValue $cfg 'backup_path'
    $backup       = [Environment]::ExpandEnvironmentVariables($backupRaw)
    $backupSha256 = Get-RequiredConfigValue $cfg 'backup_sha256'
    if ((Get-FileHash $backup -Algorithm SHA256).Hash -ine $backupSha256) {
        throw 'Backup hash mismatch'
    }

    $inflatePath = Join-Path $PSScriptRoot 'refs\openUF\openuf\inflate.lua'
    if (-not (Test-Path -LiteralPath $inflatePath -PathType Leaf)) {
        $fallbackInflate = Join-Path $PSScriptRoot 'inflate.lua'
        if (Test-Path -LiteralPath $fallbackInflate -PathType Leaf) {
            $inflatePath = $fallbackInflate
        } else {
            throw "Missing dependency '$inflatePath'. The 'refs/' directory is git-ignored (.gitignore); place openUF's inflate.lua at '$PSScriptRoot\refs\openUF\openuf\inflate.lua' (or '$fallbackInflate') before running Install."
        }
    }
    $inflateText = ([IO.File]::ReadAllText($inflatePath)).Replace("`r","")
    if ([string]::IsNullOrWhiteSpace($inflateText)) {
        throw "Invalid dependency '$inflatePath': file is empty."
    }

    $luaFiles = [ordered]@{
        'crypto_pure.lua'  = ([IO.File]::ReadAllText("$PSScriptRoot\crypto_pure.lua")).Replace("`r","")
        'agent.lua'        = ([IO.File]::ReadAllText("$PSScriptRoot\agent.lua")).Replace("`r","")
        'inflate.lua'      = $inflateText
        'opal.lua'         = ([IO.File]::ReadAllText("$PSScriptRoot\opal.lua")).Replace("`r","")
        'travel.lua'       = ([IO.File]::ReadAllText("$PSScriptRoot\travel.lua")).Replace("`r","")
        'state_store.lua'  = ([IO.File]::ReadAllText("$PSScriptRoot\state_store.lua")).Replace("`r","")
        'wifi_collect.lua' = ([IO.File]::ReadAllText("$PSScriptRoot\wifi_collect.lua")).Replace("`r","")
        'port_collect.lua' = ([IO.File]::ReadAllText("$PSScriptRoot\port_collect.lua")).Replace("`r","")
        'wifi_sync.lua'    = ([IO.File]::ReadAllText("$PSScriptRoot\wifi_sync.lua")).Replace("`r","")
        'port_sync.lua'    = ([IO.File]::ReadAllText("$PSScriptRoot\port_sync.lua")).Replace("`r","")
        'opal_run.lua'     = ([IO.File]::ReadAllText("$PSScriptRoot\opal_run.lua")).Replace("`r","")
    }
    $initText    = ([IO.File]::ReadAllText("$PSScriptRoot\service\opal-unifi.init")).Replace("`r","")
    $uciText     = ([IO.File]::ReadAllText("$PSScriptRoot\service\opal_unifi.uci")).Replace("`r","")
    $uciText     = $uciText -replace "option controller_ip '[^']*'", "option controller_ip '$controllerIp'"
    $hotplugText = ([IO.File]::ReadAllText("$PSScriptRoot\service\99-opal-unifi.hotplug")).Replace("`r","")
    $luciCtrl    = ([IO.File]::ReadAllText("$PSScriptRoot\luci\controller\opal_unifi.lua")).Replace("`r","")
    $luciCbi     = ([IO.File]::ReadAllText("$PSScriptRoot\luci\model\cbi\opal_unifi.lua")).Replace("`r","")
    $luciView    = ([IO.File]::ReadAllText("$PSScriptRoot\luci\view\opal_unifi\status.htm")).Replace("`r","")

    [void]$sb.AppendLine(@'
check_router || exit 30
echo BEFORE_OK

/etc/init.d/opal-unifi stop 2>/dev/null || true
mkdir -p /usr/lib/opal-unifi /etc/opal-unifi /etc/hotplug.d/iface /usr/lib/lua/luci/controller /usr/lib/lua/luci/model/cbi /usr/lib/lua/luci/view/opal_unifi
chmod 755 /usr/lib/opal-unifi
chmod 700 /etc/opal-unifi
test -f /etc/opal-unifi/state.json && chmod 600 /etc/opal-unifi/state.json || true
if [ ! -d /etc/opal-unifi/preinstall-uci ]; then
    mkdir -p /etc/opal-unifi/preinstall-uci
    chmod 700 /etc/opal-unifi/preinstall-uci
    _mf=/etc/opal-unifi/preinstall-uci/manifest
    _mftmp="${_mf}.tmp"
    : > "$_mftmp"
    chmod 600 "$_mftmp"
    _vp=/etc/opal-unifi/preinstall-uci/vlan_lan_ports
    if uci -q get network.vlan_lan.ports >/dev/null 2>&1; then
        if uci -q get network.vlan_lan.ports > "${_vp}.tmp" 2>/dev/null \
            && [ -s "${_vp}.tmp" ] \
            && chmod 600 "${_vp}.tmp" \
            && mv "${_vp}.tmp" "$_vp" \
            && _dig=$(snapshot_digest "$_vp"); then
            printf 'vlan_lan_ports=present\nvlan_lan_ports_digest=%s\n' "$_dig" >> "$_mftmp"
        else
            rm -f "${_vp}.tmp" "$_vp"
            printf 'vlan_lan_ports=error\n' >> "$_mftmp"
        fi
    else
        rm -f "${_vp}.tmp" "$_vp"
        printf 'vlan_lan_ports=absent\n' >> "$_mftmp"
    fi
    for sec in default_radio0 default_radio1; do
        _dst="/etc/opal-unifi/preinstall-uci/$sec.uci"
        if uci -q get "wireless.$sec" >/dev/null 2>&1; then
            if uci show "wireless.$sec" > "${_dst}.tmp" 2>/dev/null \
                && [ -s "${_dst}.tmp" ] \
                && grep -q "^wireless\.${sec}=" "${_dst}.tmp" \
                && chmod 600 "${_dst}.tmp" \
                && mv "${_dst}.tmp" "$_dst" \
                && _dig=$(snapshot_digest "$_dst"); then
                printf '%s=present\n%s_digest=%s\n' "$sec" "$sec" "$_dig" >> "$_mftmp"
            else
                rm -f "${_dst}.tmp" "$_dst"
                printf '%s=error\n' "$sec" >> "$_mftmp"
            fi
        else
            rm -f "${_dst}.tmp" "$_dst"
            printf '%s=absent\n' "$sec" >> "$_mftmp"
        fi
    done
    printf 'manifest_complete=1\n' >> "$_mftmp"
    chmod 600 "$_mftmp"
    mv "$_mftmp" "$_mf"
fi
'@)

    foreach ($kv in $luaFiles.GetEnumerator()) {
        $marker = "EOF_INST_" + ($kv.Key -replace '[^A-Za-z0-9]','_').ToUpper()
        [void]$sb.AppendLine("cat <<'$marker' > /usr/lib/opal-unifi/$($kv.Key)")
        [void]$sb.AppendLine($kv.Value.TrimEnd("`n"))
        [void]$sb.AppendLine($marker)
    }

    [void]$sb.AppendLine("if [ ! -f /etc/config/opal_unifi ]; then")
    [void]$sb.AppendLine("cat <<'EOF_UCI' > /etc/config/opal_unifi")
    [void]$sb.AppendLine($uciText.TrimEnd("`n"))
    [void]$sb.AppendLine("EOF_UCI")
    if ($wlanId -ne '') {
        [void]$sb.AppendLine("  uci set opal_unifi.main.wlan_id='$wlanId'")
        [void]$sb.AppendLine("  uci commit opal_unifi")
    }
    [void]$sb.AppendLine("else")
    [void]$sb.AppendLine("  uci -q get opal_unifi.main.controller_ip >/dev/null || uci set opal_unifi.main.controller_ip='$controllerIp'")
    [void]$sb.AppendLine("  uci -q get opal_unifi.main.transport_mode >/dev/null || uci set opal_unifi.main.transport_mode='auto'")
    [void]$sb.AppendLine("  uci -q get opal_unifi.main.wg_iface >/dev/null || uci set opal_unifi.main.wg_iface='wgclient1'")
    if ($wlanId -ne '') {
        [void]$sb.AppendLine("  uci -q get opal_unifi.main.wlan_id >/dev/null || uci set opal_unifi.main.wlan_id='$wlanId'")
    }
    [void]$sb.AppendLine("  uci -q get opal_unifi.main.wifi_sync >/dev/null || uci set opal_unifi.main.wifi_sync='1'")
    [void]$sb.AppendLine("  uci commit opal_unifi")
    [void]$sb.AppendLine("fi")

    [void]$sb.AppendLine("cat <<'EOF_INIT' > /etc/init.d/opal-unifi")
    [void]$sb.AppendLine($initText.TrimEnd("`n"))
    [void]$sb.AppendLine("EOF_INIT")

    [void]$sb.AppendLine("cat <<'EOF_HOTPLUG' > /etc/hotplug.d/iface/99-opal-unifi")
    [void]$sb.AppendLine($hotplugText.TrimEnd("`n"))
    [void]$sb.AppendLine("EOF_HOTPLUG")

    [void]$sb.AppendLine("cat <<'EOF_LUCI_CTRL' > /usr/lib/lua/luci/controller/opal_unifi.lua")
    [void]$sb.AppendLine($luciCtrl.TrimEnd("`n"))
    [void]$sb.AppendLine("EOF_LUCI_CTRL")

    [void]$sb.AppendLine("cat <<'EOF_LUCI_CBI' > /usr/lib/lua/luci/model/cbi/opal_unifi.lua")
    [void]$sb.AppendLine($luciCbi.TrimEnd("`n"))
    [void]$sb.AppendLine("EOF_LUCI_CBI")

    [void]$sb.AppendLine("cat <<'EOF_LUCI_VIEW' > /usr/lib/lua/luci/view/opal_unifi/status.htm")
    [void]$sb.AppendLine($luciView.TrimEnd("`n"))
    [void]$sb.AppendLine("EOF_LUCI_VIEW")

    [void]$sb.AppendLine(@'
# Idempotent, strictly bounded migration of the isolated-VLAN policy rules.
# Older releases wrote priority 6500, below GL kmwan's "fwmark 0x8000/0xf000 ->
# main" rule at 6000, so VLAN traffic leaked out the WAN. Only existing
# network.rt_unifi_v<vid> sections are touched; vlan_wan, wgclient1, br-lan,
# sta1 and every other section are left untouched.
_rt_changed=0
for _s in $({ uci show network 2>/dev/null || true; } | sed -n 's/^network\.\(rt_unifi_v[0-9][0-9]*\)=.*/\1/p'); do
    _vid=${_s#rt_unifi_v}
    _cur=$(uci -q get "network.$_s.priority" || true)
    _need_prio=0
    case "$_cur" in
        ''|0*|*[!0-9]*) _need_prio=1 ;;
        *)
            if [ "$_cur" -le 800 ] || [ "$_cur" -ge 6000 ]; then
                _need_prio=1
            fi
            ;;
    esac
    if [ "$_need_prio" = "1" ]; then
        uci set "network.$_s.priority=5500"
        _rt_changed=1
    fi
    _cin=$(uci -q get "network.$_s.in" || true)
    if [ "$_cin" != "unifi_v$_vid" ]; then
        uci set "network.$_s.in=unifi_v$_vid"
        _rt_changed=1
    fi
done
if [ "$_rt_changed" = "1" ]; then
    uci commit network
    /etc/init.d/network reload || { echo NETWORK_RELOAD_FAILED; exit 35; }
    echo RT_RULES_MIGRATED
else
    echo RT_RULES_OK
fi

# Idempotent, strictly bounded defense-in-depth rule blocking inter-VLAN
# 192.168.0.0/16 traffic for existing network.unifi_v<vid> interfaces.
_fw_changed=0
for _if in $({ uci show network 2>/dev/null || true; } | sed -n 's/^network\.\(unifi_v[0-9][0-9]*\)=interface$/\1/p'); do
    _r="rule_${_if}_blk_priv"
    _need_fw=0
    if [ "$(uci -q get "firewall.$_r" || true)" != "rule" ] \
        || [ "$(uci -q get "firewall.$_r.name" || true)" != "Block-$_if-Private192" ] \
        || [ "$(uci -q get "firewall.$_r.src" || true)" != "$_if" ] \
        || [ "$(uci -q get "firewall.$_r.dest" || true)" != "*" ] \
        || [ "$(uci -q get "firewall.$_r.dest_ip" || true)" != "192.168.0.0/16" ] \
        || [ "$(uci -q get "firewall.$_r.proto" || true)" != "all" ] \
        || [ "$(uci -q get "firewall.$_r.target" || true)" != "REJECT" ]; then
        _need_fw=1
    fi
    if [ "$_need_fw" = "1" ]; then
        uci set "firewall.$_r=rule"
        uci set "firewall.$_r.name=Block-$_if-Private192"
        uci set "firewall.$_r.src=$_if"
        uci set "firewall.$_r.dest=*"
        uci set "firewall.$_r.dest_ip=192.168.0.0/16"
        uci set "firewall.$_r.proto=all"
        uci set "firewall.$_r.target=REJECT"
        _fw_changed=1
    fi
done
if [ "$_fw_changed" = "1" ]; then
    uci commit firewall
    /etc/init.d/firewall reload || { echo FIREWALL_RELOAD_FAILED; exit 36; }
    echo FW_PRIV_MIGRATED
else
    echo FW_PRIV_OK
fi
'@)

    [void]$sb.AppendLine(@'
chmod 755 /etc/init.d/opal-unifi /etc/hotplug.d/iface/99-opal-unifi
rm -f /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/opal-unifi enable
/etc/init.d/opal-unifi start
sleep 4
PID=$(pgrep -f '/usr/lib/opal-unifi/opal_run.lua' || true)
test -n "$PID" || { echo SERVICE_NOT_RUNNING; exit 32; }
echo "SERVICE_PID=$PID"
echo "ENABLED=$(ls /etc/rc.d/S99opal-unifi 2>/dev/null || echo missing)"
echo "LUCI_INSTALLED=$(test -f /usr/lib/lua/luci/controller/opal_unifi.lua && echo yes || echo no)"
echo "HOTPLUG_INSTALLED=$(test -x /etc/hotplug.d/iface/99-opal-unifi && echo yes || echo no)"
check_table1001_blackhole
check_router || exit 31
echo AFTER_OK
'@)
}
elseif ($Mode -eq 'Status') {
    [void]$sb.AppendLine(@'
echo "PID=$(pgrep -f '/usr/lib/opal-unifi/opal_run.lua' || echo stopped)"
echo "ENABLED=$(ls /etc/rc.d/S99opal-unifi 2>/dev/null || echo disabled)"
echo "UCI_ENABLED=$(uci -q get opal_unifi.main.enabled || echo unset)"
echo "PROFILE=$(uci -q get opal_unifi.main.profile || echo unset)"
echo "STATE_FILE=$(test -f /etc/opal-unifi/state.json && echo present || echo absent)"
check_table1001_blackhole
logread | grep -E 'TICK=|WAIT_ROUTE=|STATE_|opal-unifi' | tail -n 15 || true
'@)
}
elseif ($Mode -eq 'Logs') {
    [void]$sb.AppendLine("logread | grep -E 'TICK=|WAIT_ROUTE=|STATE_|opal-unifi' | tail -n 40 || true")
}
elseif ($Mode -eq 'Restart') {
    [void]$sb.AppendLine(@'
/etc/init.d/opal-unifi restart
sleep 3
echo "PID=$(pgrep -f '/usr/lib/opal-unifi/opal_run.lua' || echo stopped)"
'@)
}
elseif ($Mode -eq 'Uninstall') {
    [void]$sb.AppendLine(@'
check_router || exit 30
echo BEFORE_OK
if [ -x /etc/init.d/opal-unifi ]; then
    /etc/init.d/opal-unifi stop || true
    /etc/init.d/opal-unifi disable || true
fi
_restore_warn=0
manifest_state() {
    _mkey=$1
    _mfile=/etc/opal-unifi/preinstall-uci/manifest
    if [ ! -f "$_mfile" ]; then
        printf 'missing'
        return 0
    fi
    awk -F= -v k="$_mkey" '$1 == k { val=$2; found=1 } END { if (found) printf "%s", val; else printf "missing" }' "$_mfile" 2>/dev/null || printf 'missing'
}
uci_decode_scalar() {
    printf '%s' "$1" | awk '
        BEGIN { raw = ""; first = 1 }
        { raw = (first ? $0 : raw "\n" $0); first = 0 }
        END {
            n = length(raw)
            if (n < 2 || substr(raw, 1, 1) != "\047" || substr(raw, n, 1) != "\047") exit 1
            out = ""
            i = 2
            while (i < n) {
                if (substr(raw, i, 4) == "\047\\\047\047") {
                    out = out "\047"
                    i += 4
                } else if (substr(raw, i, 1) == "\047") {
                    exit 1
                } else {
                    out = out substr(raw, i, 1)
                    i += 1
                }
            }
            if (i != n) exit 1
            printf "%s", out
        }
    '
}
snapshot_file_intact() {
    _key=$1
    _file=$2
    [ "$(manifest_state manifest_complete)" = "1" ] || return 1
    _exp=$(manifest_state "${_key}_digest")
    case "$_exp" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[1-9]*) ;;
        *) return 1 ;;
    esac
    _exp_sz=${_exp#*:}
    case "$_exp_sz" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    [ -s "$_file" ] || return 1
    _got=$(snapshot_digest "$_file") || return 1
    [ "$_got" = "$_exp" ]
}
# Phase 1: global read-only pre-validation of the entire preinstall-uci
# snapshot (manifest_complete=1, vlan_lan_ports, default_radio0, default_radio1)
# before ANY mutation of network.vlan_lan.ports or wireless.default_radio[01].
_snapshot_valid=1
if [ "$(manifest_state manifest_complete)" != "1" ]; then
    _snapshot_valid=0
fi
_vlan_state=$(manifest_state vlan_lan_ports)
EXPECTED_LAN_PORTS=''
if [ "$_snapshot_valid" = "1" ]; then
    if [ "$_vlan_state" = "present" ]; then
        if snapshot_file_intact vlan_lan_ports /etc/opal-unifi/preinstall-uci/vlan_lan_ports; then
            ORIG_LAN_PORTS=$(cat /etc/opal-unifi/preinstall-uci/vlan_lan_ports 2>/dev/null || true)
            if [ -n "$ORIG_LAN_PORTS" ]; then
                EXPECTED_LAN_PORTS="$ORIG_LAN_PORTS"
            else
                _snapshot_valid=0
            fi
        else
            _snapshot_valid=0
        fi
    elif [ "$_vlan_state" = "absent" ]; then
        :
    else
        _snapshot_valid=0
    fi
fi
if [ "$_snapshot_valid" = "1" ]; then
    for sec in default_radio0 default_radio1; do
        _sec_state=$(manifest_state "$sec")
        _sec_file="/etc/opal-unifi/preinstall-uci/$sec.uci"
        if [ "$_sec_state" = "present" ]; then
            _pre_opts=0
            if ! snapshot_file_intact "$sec" "$_sec_file"; then
                _snapshot_valid=0
            else
                while IFS= read -r line || [ -n "$line" ]; do
                    [ -z "$line" ] && continue
                    case "$line" in
                        wireless."$sec".*=*)
                            raw_v=${line#*=}
                            if uci_decode_scalar "$raw_v" >/dev/null; then
                                _pre_opts=$((_pre_opts + 1))
                            else
                                _snapshot_valid=0
                            fi
                            ;;
                        wireless."$sec"=*)
                            ;;
                        *)
                            _snapshot_valid=0
                            ;;
                    esac
                done < "$_sec_file"
                if [ "$_pre_opts" -eq 0 ]; then
                    _snapshot_valid=0
                fi
            fi
        elif [ "$_sec_state" = "absent" ]; then
            :
        else
            _snapshot_valid=0
        fi
    done
fi
# Phase 2: all-or-nothing replay. If any target failed Phase 1, leave
# network.vlan_lan.ports and both default radios untouched and flag _restore_warn=1.
if [ "$_snapshot_valid" = "1" ]; then
    if [ "$_vlan_state" = "present" ]; then
        uci set "network.vlan_lan.ports=$EXPECTED_LAN_PORTS" || _restore_warn=1
    fi
    for sec in default_radio0 default_radio1; do
        _sec_state=$(manifest_state "$sec")
        _sec_file="/etc/opal-unifi/preinstall-uci/$sec.uci"
        if [ "$_sec_state" = "present" ]; then
            for opt in ssid encryption key hidden isolate disabled; do
                if uci -q get "wireless.$sec.$opt" >/dev/null 2>&1; then
                    uci -q delete "wireless.$sec.$opt" || _restore_warn=1
                fi
            done
            while IFS= read -r line || [ -n "$line" ]; do
                case "$line" in
                    wireless."$sec".*=*)
                        k=${line%%=*}
                        raw_v=${line#*=}
                        if v=$(uci_decode_scalar "$raw_v"); then
                            uci set "$k=$v" || _restore_warn=1
                        else
                            _restore_warn=1
                        fi
                        ;;
                esac
            done < "$_sec_file"
        fi
    done
else
    _restore_warn=1
fi
# Delete every matching UCI section idempotently. Under set -eu a failing
# "uci show" must set _restore_warn=1 so a read error never masquerades as
# "zero leftovers".
cleanup_uci_sections() {
    _pkg=$1
    _pat=$2
    if ! _dump=$(uci show "$_pkg" 2>/dev/null); then
        _restore_warn=1
        return 0
    fi
    for _s in $(printf '%s\n' "$_dump" | sed -n "$_pat"); do
        uci -q delete "$_pkg.$_s" || _restore_warn=1
    done
}
cleanup_uci_sections network 's/^network\.\(sw_unifi_v[0-9][0-9]*\|unifi_v[0-9][0-9]*\|rt_unifi_v[0-9][0-9]*\)=.*/\1/p'
cleanup_uci_sections dhcp 's/^dhcp\.\(unifi_v[0-9][0-9]*\)=.*/\1/p'
cleanup_uci_sections firewall 's/^firewall\.\([a-z_]*unifi_v[0-9][0-9]*[a-z_]*\)=.*/\1/p'
cleanup_uci_sections wireless 's/^wireless\.\(unifi_v[0-9][0-9]*_r[01]\)=.*/\1/p; s/^wireless\.\(unifi_v[0-9][0-9]*_r[01]_[0-9][0-9]*\)=.*/\1/p'
# Commits and reloads are best-effort: their failure sets _restore_warn=1
# without stopping the remaining cleanup or the final hard checks below.
uci commit network || _restore_warn=1
uci commit dhcp || _restore_warn=1
uci commit firewall || _restore_warn=1
uci commit wireless || _restore_warn=1
/etc/init.d/network reload || _restore_warn=1
/etc/init.d/dnsmasq reload || _restore_warn=1
/etc/init.d/firewall reload || _restore_warn=1
wifi reload || _restore_warn=1
_leftover=0
check_uci_leftovers() {
    _pkg=$1
    _pat=$2
    if ! _dump=$(uci show "$_pkg" 2>/dev/null); then
        _restore_warn=1
        return 0
    fi
    _rem=$(printf '%s\n' "$_dump" | sed -n "$_pat")
    if [ -n "$_rem" ]; then
        _leftover=1
    fi
}
check_uci_leftovers network 's/^network\.\(sw_unifi_v[0-9][0-9]*\|unifi_v[0-9][0-9]*\|rt_unifi_v[0-9][0-9]*\)=.*/\1/p'
check_uci_leftovers dhcp 's/^dhcp\.\(unifi_v[0-9][0-9]*\)=.*/\1/p'
check_uci_leftovers firewall 's/^firewall\.\([a-z_]*unifi_v[0-9][0-9]*[a-z_]*\)=.*/\1/p'
check_uci_leftovers wireless 's/^wireless\.\(unifi_v[0-9][0-9]*_r[01]\)=.*/\1/p; s/^wireless\.\(unifi_v[0-9][0-9]*_r[01]_[0-9][0-9]*\)=.*/\1/p'
if [ "$_snapshot_valid" = "1" ]; then
    if [ "$_vlan_state" = "present" ]; then
        _cur_ports=$(uci -q get network.vlan_lan.ports 2>/dev/null || true)
        if [ "$_cur_ports" != "$EXPECTED_LAN_PORTS" ]; then
            _restore_warn=1
        fi
    elif [ "$_vlan_state" = "absent" ]; then
        if uci -q get network.vlan_lan.ports >/dev/null 2>&1; then
            _restore_warn=1
        fi
    fi
    for sec in default_radio0 default_radio1; do
        _sec_state=$(manifest_state "$sec")
        _sec_file="/etc/opal-unifi/preinstall-uci/$sec.uci"
        if [ "$_sec_state" = "present" ]; then
            _verified=0
            while IFS= read -r line || [ -n "$line" ]; do
                case "$line" in
                    wireless."$sec".*=*)
                        k=${line%%=*}
                        raw_v=${line#*=}
                        if v=$(uci_decode_scalar "$raw_v"); then
                            _cur=$(uci -q get "$k" 2>/dev/null || true)
                            if [ "$_cur" != "$v" ]; then
                                _restore_warn=1
                            fi
                            _verified=$((_verified + 1))
                        else
                            _restore_warn=1
                        fi
                        ;;
                esac
            done < "$_sec_file"
            if [ "$_verified" -eq 0 ]; then
                _restore_warn=1
            fi
            for opt in ssid encryption key hidden isolate disabled; do
                if ! grep -Fq "wireless.$sec.$opt=" "$_sec_file"; then
                    if uci -q get "wireless.$sec.$opt" >/dev/null 2>&1; then
                        _restore_warn=1
                    fi
                fi
            done
        elif [ "$_sec_state" = "absent" ]; then
            if uci -q get "wireless.$sec" >/dev/null 2>&1; then
                _restore_warn=1
            fi
        fi
    done
else
    _restore_warn=1
fi
rm -rf /etc/init.d/opal-unifi /etc/hotplug.d/iface/99-opal-unifi /usr/lib/opal-unifi /etc/config/opal_unifi /tmp/opal-unifi-status.json /usr/lib/lua/luci/controller/opal_unifi.lua /usr/lib/lua/luci/model/cbi/opal_unifi.lua /usr/lib/lua/luci/view/opal_unifi /tmp/luci-indexcache /tmp/luci-modulecache/*
sleep 1
PID=$(pgrep -f '/usr/lib/opal-unifi/opal_run.lua' || true)
if [ -n "$PID" ]; then
    echo STILL_RUNNING
    echo UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED
    exit 33
fi
if ! check_router; then
    echo UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED
    exit 31
fi
echo AFTER_OK
if [ "$_restore_warn" = "0" ] && [ "$_leftover" = "0" ]; then
    rm -rf /etc/opal-unifi
    echo PREINSTALL_SNAPSHOT_REMOVED
    echo UNINSTALLED_OK
    exit 0
else
    rm -f /etc/opal-unifi/state.json /etc/opal-unifi/state.json.tmp
    echo UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED
    exit 34
fi
'@)
}

$script = $sb.ToString().Replace("`r", "")
$out = $script | ssh.exe @sshOpts ("root@" + $opalLanIp) "tr -d '\015' | sh -s"
$code = $LASTEXITCODE
$out
if ($Mode -in @('Install','Status') -and $out -contains 'TABLE1001_BLACKHOLE_MISSING_WARN') {
    Write-Warning "GL.iNet table 1001 'blackhole default' route was not detected. Isolated VLAN fail-closed behavior cannot be guaranteed until table 1001 has a blackhole default route."
}
if ($Mode -eq 'Uninstall' -and $code -eq 34) {
    throw "Partial uninstall (exit 34): some UCI settings could not be restored or verified cleanly. '/etc/opal-unifi/preinstall-uci' has been preserved on the router; inspect UCI or restore your verified LuCI backup."
}
if ($code -ne 0 -or $out -notcontains 'OPAL_LAN_OK') { throw "SSH $Mode failed ($code)" }
