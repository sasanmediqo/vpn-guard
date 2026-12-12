[CmdletBinding()]
param(
    [string]$Binary = (Join-Path $PSScriptRoot '..\build\vpn-guard-core.exe'),
    [Parameter(Mandatory)][string]$Config
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open an elevated PowerShell prompt.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use native 64-bit PowerShell.' }

$binaryPath = (Resolve-Path -LiteralPath $Binary).Path
$configPath = (Resolve-Path -LiteralPath $Config).Path
& $binaryPath validate $configPath
if ($LASTEXITCODE -ne 0) { throw 'The supplied VPN Guard configuration failed validation.' }

$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'LocalVpnGuard'
$state = Join-Path $root 'state'
$core = Join-Path $root 'vpn-guard-core.exe'
$serviceCommand = '"' + $core + '" service'

function Set-GuardAcl([string]$Path, [bool]$PublicRead) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl.SetOwner($admin)
    $rules = @(@{ Sid = 'S-1-5-18'; Right = 'FullControl' },
               @{ Sid = 'S-1-5-32-544'; Right = 'FullControl' })
    if ($PublicRead) { $rules += @{ Sid = 'S-1-5-32-545'; Right = 'ReadAndExecute' } }
    foreach ($rule in $rules) {
        $sid = [Security.Principal.SecurityIdentifier]::new($rule.Sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, $rule.Right, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Assert-PlainDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing unexpected directory or reparse point at $Path"
    }
}

$existing = Get-CimInstance Win32_Service -Filter "Name='VpnGuard'"
if ($existing) {
    if ($existing.PathName -ne $serviceCommand -or $existing.StartName -ne 'LocalSystem') {
        throw 'A service named VpnGuard already exists with different ownership.'
    }
    Assert-PlainDirectory $root
    Assert-PlainDirectory $state
    $guardConfig = Join-Path $state 'vpn-guard.conf'
    if ((Get-FileHash -LiteralPath $core).Hash -ne (Get-FileHash -LiteralPath $binaryPath).Hash -or
        (Get-FileHash -LiteralPath $guardConfig).Hash -ne (Get-FileHash -LiteralPath $configPath).Hash) {
        throw 'VPN Guard is already installed. Use reload for configuration changes or uninstall before replacing the build.'
    }
    Write-Output "VPN Guard is already installed at $root"
    return
}

if (Test-Path -LiteralPath $root) { throw "An existing installation directory needs administrator review: $root" }
if (Get-ScheduledTask -TaskName 'LocalVpnGuardRollback' -ErrorAction SilentlyContinue) {
    throw 'A rollback task with the same name already exists.'
}
if ([Diagnostics.EventLog]::SourceExists('VpnGuard')) {
    throw 'The VpnGuard event source already exists.'
}

$directoryCreated = $false
$serviceCreated = $false
$eventCreated = $false
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $directoryCreated = $true
    Set-GuardAcl $root $true
    New-Item -ItemType Directory -Path $state | Out-Null
    Set-GuardAcl $state $false
    Copy-Item -LiteralPath $binaryPath -Destination $core
    Copy-Item -LiteralPath $configPath -Destination (Join-Path $state 'vpn-guard.conf')
    foreach ($file in @('vpn-guard.ps1', 'vpn-guard.cmd')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination (Join-Path $root $file)
    }
    New-EventLog -LogName Application -Source VpnGuard
    $eventCreated = $true
    New-Service -Name VpnGuard -BinaryPathName $serviceCommand -DisplayName 'VPN Guard' -StartupType Automatic -DependsOn BFE | Out-Null
    $serviceCreated = $true
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    & $sc failure VpnGuard reset= 86400 actions= restart/1000/restart/5000/restart/15000
    if ($LASTEXITCODE -ne 0) { throw 'Could not set SCM recovery actions.' }
    & $sc failureflag VpnGuard 1
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable SCM recovery on service errors.' }
    Write-Output "Installed at $root. Firewall policy is unchanged. Connect OpenVPN and run vpn-guard.cmd doctor."
} catch {
    if ($serviceCreated) { & (Join-Path $env:SystemRoot 'System32\sc.exe') delete VpnGuard | Out-Null }
    if ($eventCreated) { Remove-EventLog -Source VpnGuard }
    if ($directoryCreated) { Remove-Item -LiteralPath $root -Recurse -Force }
    throw
}
