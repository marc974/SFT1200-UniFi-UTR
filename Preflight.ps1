# Windows PowerShell 5.1 / PowerShell 7. No SSH login or controller traffic.
[CmdletBinding()]
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'

function Get-AddressText {
    param($Value)
    if ($Value.IPAddress) { return [string]$Value.IPAddress }
    return [string]$Value
}

function Test-OpalPath {
    param($Diagnosis, $Adapter)
    if ($Diagnosis.RouteDiagnosticsSucceeded -ne $true -or
        $Diagnosis.SelectedNetRoute.NextHop -ne '0.0.0.0' -or
        $Adapter.Status -ne 'Up' -or $Adapter.HardwareInterface -ne $true -or
        $Adapter.ifIndex -ne $Diagnosis.OutgoingInterfaceIndex) { return $false }
    $address = Get-AddressText $Diagnosis.SelectedSourceAddress
    if ($address -notmatch '^192\.168\.8\.([0-9]{1,3})$') { return $false }
    $hostNumber = [int]$Matches[1]
    return ($hostNumber -ge 2 -and $hostNumber -le 254)
}

if ($SelfTest) {
    $route = @{RouteDiagnosticsSucceeded=$true; SelectedNetRoute=@{NextHop='0.0.0.0'}
        SelectedSourceAddress='192.168.8.100'; OutgoingInterfaceIndex=4}
    $nic = @{Status='Up'; HardwareInterface=$true; ifIndex=4}
    if (!(Test-OpalPath $route $nic)) { throw 'Direct path' }
    foreach ($ip in '192.0.2.10','192.168.8.1','192.168.8.255','') {
        $copy=$route.Clone()
        $copy.SelectedSourceAddress=$ip
        if (Test-OpalPath $copy $nic) { throw 'Source' }
    }
    $nic.HardwareInterface=$false
    if (Test-OpalPath $route $nic) { throw 'Virtual' }
    $nic.HardwareInterface=$true
    $route.SelectedNetRoute.NextHop='192.168.8.254'
    if (Test-OpalPath $route $nic) { throw 'Gateway' }
    $route.SelectedNetRoute.NextHop='0.0.0.0'
    $nic.ifIndex=7
    if (Test-OpalPath $route $nic) { throw 'Interface' }
    $nic.ifIndex=4
    $route.SelectedSourceAddress=[pscustomobject]@{IPAddress='192.168.8.100'}
    if (!(Test-OpalPath $route $nic)) { throw 'Source object' }
    'OK - 9 tests locaux, aucun acces reseau.'
    return
}

if ($env:OS -ne 'Windows_NT') { throw 'Windows local requis.' }
$target='192.168.8.1'
$diagnosis=Test-NetConnection -ComputerName $target -DiagnoseRouting -InformationLevel Detailed
if (!$diagnosis.RouteDiagnosticsSucceeded) { throw 'Route introuvable.' }
$adapter=Get-NetAdapter -InterfaceIndex $diagnosis.OutgoingInterfaceIndex
if (!(Test-OpalPath $diagnosis $adapter)) {
    throw 'Chemin LAN direct non confirme. Verifier les routes et les VPN.'
}
$tcp=Test-NetConnection -ComputerName $target -Port 22 -InformationLevel Detailed
if (!$tcp.TcpTestSucceeded) { throw 'TCP 22 inaccessible. Authentification non testee.' }
if ($tcp.InterfaceAlias -ne $adapter.Name -or
    (Get-AddressText $tcp.SourceAddress) -ne (Get-AddressText $diagnosis.SelectedSourceAddress)) {
    throw 'Chemin TCP different de la route prevue.'
}
'LAN direct et TCP 22 disponibles. Identite et empreinte SSH encore a verifier.'
