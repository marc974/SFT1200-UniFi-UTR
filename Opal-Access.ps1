param(
    [ValidateSet('Install','Check','Inspect','Remove')] [string]$Mode = 'Check',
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

function Get-ValidatedPublicKey {
    param([string]$PubPath, [string]$ExpectedComment)
    if ($ExpectedComment -match 'REPLACE_WITH_' -or $ExpectedComment -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        throw "Invalid expected comment '$ExpectedComment': must not contain 'REPLACE_WITH_' and must match ^[A-Za-z0-9][A-Za-z0-9._-]*$."
    }
    if (-not (Test-Path -LiteralPath $PubPath -PathType Leaf)) {
        throw "Public key file not found: '$PubPath'."
    }
    $raw = ([IO.File]::ReadAllText($PubPath)).Replace("`r", '')
    $lines = @($raw -split "`n" | Where-Object { $_ -ne '' })
    if ($lines.Count -ne 1) {
        throw "Public key file '$PubPath' must contain exactly one non-empty line (found $($lines.Count))."
    }
    $line = $lines[0].Trim()
    if ($line -cnotmatch ('^ssh-rsa ([A-Za-z0-9+/]+=*) ' + [regex]::Escape($ExpectedComment) + '$')) {
        throw "Public key format or comment mismatch (expected comment '$ExpectedComment')."
    }
    $blob = $Matches[1]
    $markers = @(
        '__PUBLIC__',
        '__BLOB__',
        '__KEY_COMMENT__',
        '__LAN_SOURCE_IP__',
        '__OPAL_LAN_IP__',
        '__CONTROLLER_IP__'
    )
    foreach ($marker in $markers) {
        if ($line.Contains($marker) -or $ExpectedComment.Contains($marker)) {
            throw "Public key or comment contains reserved substitution marker '$marker'."
        }
    }
    return @{ Line = $line; Blob = $blob }
}

$pin          = Get-RequiredConfigValue $cfg 'host_key_pin'
$clientPin    = Get-RequiredConfigValue $cfg 'client_key_pin'
$lanSourceIp  = Get-RequiredConfigValue $cfg 'lan_source_ip'
$sshDirRaw    = Get-RequiredConfigValue $cfg 'ssh_dir'
$dir          = [Environment]::ExpandEnvironmentVariables($sshDirRaw)

$opalLanIp    = if ([string]::IsNullOrWhiteSpace([string]$cfg.opal_lan_ip)) { '192.168.8.1' } else { ([string]$cfg.opal_lan_ip).Trim() }
$controllerIp = if ([string]::IsNullOrWhiteSpace([string]$cfg.controller_ip)) { '10.0.0.1' } else { ([string]$cfg.controller_ip).Trim() }
$keyComment   = if ([string]::IsNullOrWhiteSpace([string]$cfg.key_comment)) { 'opal-unifi-admin' } else { ([string]$cfg.key_comment).Trim() }

Assert-IPv4 $lanSourceIp 'lan_source_ip'
Assert-IPv4 $opalLanIp 'opal_lan_ip'
Assert-IPv4 $controllerIp 'controller_ip'
if ($keyComment -match 'REPLACE_WITH_' -or $keyComment -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
    throw "Invalid 'key_comment' in '$ConfigPath': must not contain 'REPLACE_WITH_' and must match ^[A-Za-z0-9][A-Za-z0-9._-]*$."
}

if (((ssh-keygen.exe -lf "$dir\known_hosts") -split ' ')[1] -cne $pin) { throw 'Host pin mismatch' }
if (((ssh-keygen.exe -lf "$dir\opal.pub") -split ' ')[1] -cne $clientPin) { throw 'Client key pin mismatch' }

$options = @(
    '-F','NUL','-T','-b',$lanSourceIp,
    '-o','HostKeyAlgorithms=+ssh-rsa',
    '-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$dir\known_hosts",
    '-o','GlobalKnownHostsFile=NUL','-o','UpdateHostKeys=no',
    '-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ConnectTimeout=7'
)

$guard = @'
set -eu
cat /tmp/sysinfo/model /tmp/sysinfo/board_name 2>/dev/null | grep -Eiq '(^|[^[:alnum:]])sft-?1200([^[:alnum:]]|$)' || exit 20
set -- $SSH_CONNECTION
test "$1" = __LAN_SOURCE_IP__ && test "$3" = __OPAL_LAN_IP__ || exit 21
echo OPAL_LAN_OK
'@
$guard = $guard.Replace('__LAN_SOURCE_IP__', $lanSourceIp).Replace('__OPAL_LAN_IP__', $opalLanIp)

$payload = 'echo NONINTERACTIVE_OK'

if ($Mode -eq 'Install') {
    $host.UI.RawUI.WindowTitle = 'Opal - SSH key installation'
    $backupRaw    = Get-RequiredConfigValue $cfg 'backup_path'
    $backup       = [Environment]::ExpandEnvironmentVariables($backupRaw)
    $backupSha256 = Get-RequiredConfigValue $cfg 'backup_sha256'
    if ((Get-FileHash $backup -Algorithm SHA256).Hash -ine $backupSha256 -or (python -B verify_backup.py $backup) -cne $pin) {
        throw 'Backup verification failed'
    }
    $pubInfo = Get-ValidatedPublicKey "$dir\opal.pub" $keyComment
    $options += @('-o','PreferredAuthentications=password','-o','NumberOfPasswordPrompts=1')
    $payload = @'
umask 077
opkg status dropbear | grep '^Version:'
test -d /etc/dropbear && test ! -L /etc/dropbear || exit 22
f=/etc/dropbear/authorized_keys
test ! -L "$f" || exit 23
if test -e "$f"; then
    test -f "$f"
    dup=$(awk -v blob='__BLOB__' -v cmt='__KEY_COMMENT__' '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
        $NF == cmt { found=1 }
        { for (i=1; i<=NF; i++) if ($i == blob) found=1 }
        END { print (found ? 1 : 0) }
    ' "$f")
    if test "$dup" != "0"; then echo DUPLICATE; exit 24; fi
    echo EXISTING_FILE
    if test -s "$f" && test "$(tail -c 1 "$f" | wc -l)" -eq 0; then printf '\n' >> "$f"; fi
else
    echo NEW_FILE
fi
cat >> "$f" <<'PUBLIC'
no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,command="set -- $SSH_CONNECTION; test x$1 = x__LAN_SOURCE_IP__ && test x$3 = x__OPAL_LAN_IP__ && tr -d '\015' | sh -s" __PUBLIC__
PUBLIC
added=$(awk -v blob='__BLOB__' -v cmt='__KEY_COMMENT__' '
    !/^[[:space:]]*#/ && NF>=3 && $(NF-2)=="ssh-rsa" && $(NF-1)==blob && $NF==cmt { c++ }
    END { print c+0 }
' "$f")
test "$added" = "1"
echo INSTALLED
'@
    $payload = $payload.
        Replace('__LAN_SOURCE_IP__', $lanSourceIp).
        Replace('__OPAL_LAN_IP__', $opalLanIp).
        Replace('__KEY_COMMENT__', $keyComment).
        Replace('__PUBLIC__', $pubInfo.Line).
        Replace('__BLOB__', $pubInfo.Blob)
    'WAITING' | Set-Content access-local.txt
} else {
    $options += @('-i',"$dir\opal",'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','PubkeyAcceptedAlgorithms=+ssh-rsa','-o','PreferredAuthentications=publickey')
}

if ($Mode -eq 'Remove') {
    $pubInfo = Get-ValidatedPublicKey "$dir\opal.pub" $keyComment
    $payload = @'
umask 077
f=/etc/dropbear/authorized_keys
test ! -L "$f" && test -f "$f" || exit 25
before=$(wc -l < "$f")
match_count=$(awk -v blob='__BLOB__' -v cmt='__KEY_COMMENT__' '
    !/^[[:space:]]*#/ && NF>=3 && $(NF-2)=="ssh-rsa" && $(NF-1)==blob && $NF==cmt { c++ }
    END { print c+0 }
' "$f")
test "$match_count" = "1" || exit 25
tmp="${f}.tmp.$$"
rm -f "$tmp"
awk -v blob='__BLOB__' -v cmt='__KEY_COMMENT__' '
    !/^[[:space:]]*#/ && NF>=3 && $(NF-2)=="ssh-rsa" && $(NF-1)==blob && $NF==cmt { next }
    { print }
' "$f" > "$tmp"
after=$(wc -l < "$tmp")
remain_count=$(awk -v blob='__BLOB__' -v cmt='__KEY_COMMENT__' '
    !/^[[:space:]]*#/ && NF>=3 && $(NF-2)=="ssh-rsa" && $(NF-1)==blob && $NF==cmt { c++ }
    END { print c+0 }
' "$tmp")
test "$after" -eq $((before - 1)) && test "$remain_count" = "0" || { rm -f "$tmp"; exit 26; }
chmod 600 "$tmp"
mv "$tmp" "$f"
echo REMOVED
'@
    $payload = $payload.
        Replace('__KEY_COMMENT__', $keyComment).
        Replace('__BLOB__', $pubInfo.Blob)
}

if ($Mode -eq 'Inspect') {
    $payload = @'
ip -4 route get __CONTROLLER_IP__
ip -4 route get 255.255.255.255
for i in br-lan eth0.1 eth0.2; do echo "$i $(cat /sys/class/net/$i/address)"; done
uci -q get network.lan_dev.macaddr
opkg status dropbear | grep '^Version:'
command -v tcpdump || true
command -v openssl && openssl version
openssl s_client -connect __CONTROLLER_IP__:443 -servername unifi.local </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
netstat -uln | grep ':10001 ' || echo UDP_FREE
iptables -S INPUT
iptables -S zone_wan_input | grep -E '10001|reject|drop|established|REJECT|DROP|ACCEPT|zone_wan_src' || true
iptables -S zone_wan_src_REJECT 2>/dev/null || true
echo KEY_COUNT=$(awk -v cmt='__KEY_COMMENT__' '!/^[[:space:]]*#/ && NF>=3 && $(NF-2)=="ssh-rsa" && $NF==cmt {c++} END {print c+0}' /etc/dropbear/authorized_keys)
'@
    $payload = $payload.
        Replace('__CONTROLLER_IP__', $controllerIp).
        Replace('__KEY_COMMENT__', $keyComment)
}

$body = ($guard + "`n" + $payload + "`n").Replace("`r", '')
$result = $body | ssh.exe @options ("root@" + $opalLanIp) "tr -d '\015' | sh -s"
$code = $LASTEXITCODE
if ($Mode -eq 'Install') {
    $result | Where-Object { $_ -match '^(OPAL_LAN_OK|Version: [0-9a-z.-]+|NEW_FILE|EXISTING_FILE|INSTALLED|DUPLICATE)$' } | Set-Content access-local.txt
    Add-Content access-local.txt "EXIT=$code"
} else {
    $result
}
if ($code -ne 0 -or $result -notcontains 'OPAL_LAN_OK') { throw "SSH $Mode failed ($code)" }
