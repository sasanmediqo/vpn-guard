[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    -not [Environment]::Is64BitProcess) {
    throw 'Run setup from an elevated native Windows PowerShell prompt.'
}
$binary = Join-Path $PSScriptRoot '..\build\vpn-guard-core.exe'
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    if ($env:VSCMD_ARG_TGT_ARCH -notin @('x64','arm64')) {
        throw 'Open an elevated x64 or ARM64 Visual Studio Native Tools PowerShell prompt and rerun setup.'
    }
    & (Join-Path $PSScriptRoot 'Build.ps1') | Out-Host
}

$paths = @(Get-Process -Name openvpn -ErrorAction SilentlyContinue |
    ForEach-Object Path | Where-Object { $_ } | Sort-Object -Unique)
if ($paths.Count -ne 1) {
    throw 'Connect an OpenVPN Community full-tunnel profile using a single OpenVPN installation, then rerun setup.'
}
$indices = @(foreach ($destination in @('1.0.0.1','208.67.222.222')) {
    $route = @(Find-NetRoute -RemoteIPAddress $destination | Where-Object {
        $_.CimClass.CimClassName -eq 'MSFT_NetRoute'
    })
    if ($route.Count -ne 1) { throw 'Could not identify a single route for the VPN. See windows/README.md.' }
    $route[0].InterfaceIndex
})
if ($indices[0] -ne $indices[1]) { throw 'Connect a full-tunnel profile so both route checks use the same VPN adapter.' }
$adapters = @(Get-NetAdapter -IncludeHidden | Where-Object ifIndex -eq $indices[0])
if ($adapters.Count -ne 1 -or $adapters[0].HardwareInterface -or $adapters[0].Status -ne 'Up') {
    throw 'The active routes are not on an operational VPN adapter. Check the OpenVPN profile.'
}
$adapter = $adapters[0]
$guid = ([Guid]$adapter.InterfaceGuid).ToString('B')
Write-Host "Detected adapter $($adapter.InterfaceDescription) ($guid). Read the following values from your VPN profile."
$peer = Read-Host 'VPN server IPv4 address'
if ($peer -notmatch '^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$' -or
    @($peer.Split('.') | Where-Object { [int]$_ -gt 255 }).Count -gt 0) {
    throw 'Enter a literal IPv4 address.'
}
$portText = Read-Host 'VPN server port'
if ($portText -notmatch '^[1-9][0-9]{0,4}$' -or [int]$portText -gt 65535) { throw 'Enter a port from 1 to 65535.' }
$protocol = (Read-Host 'VPN protocol (udp or tcp)').ToLowerInvariant()
if ($protocol -notin @('udp','tcp')) { throw 'Enter udp or tcp.' }

$config = New-TemporaryFile
try {
    [IO.File]::WriteAllLines($config.FullName, [string[]]@(
        "openvpn_exe=$($paths[0])"
        "adapter_guid=$guid"
        "adapter_description=$($adapter.InterfaceDescription)"
        "endpoint_ipv4=$peer"
        "endpoint_port=$portText"
        "endpoint_protocol=$protocol"
        'dhcp_broadcast=yes'
    ), [Text.UTF8Encoding]::new($false))
    & (Join-Path $PSScriptRoot 'Install.ps1') -Config $config.FullName
} finally {
    Remove-Item -LiteralPath $config.FullName -Force
}
$installed = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'LocalVpnGuard\vpn-guard.ps1'
& $installed doctor
Write-Output 'Setup has not activated the kill switch. Follow windows/README.md for the timed trial and rollback.'
