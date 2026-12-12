[CmdletBinding()]
param(
    [Parameter(Position=0)]
    [ValidateSet('install','enable','disable','status','doctor','logs','reload','test','confirm','rollback','uninstall','watchdog')]
    [string]$Command = 'status',
    [string]$Config,
    [uri]$ProbeUri,
    [ValidateRange(4,30)][int]$TrialMinutes = 10,
    [switch]$ApproveLiveChange,
    [switch]$PacketCaptureVerified
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$serviceName = 'VpnGuard'
$taskName = 'LocalVpnGuardRollback'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'LocalVpnGuard'
if ($PSScriptRoot -ine $root) { throw 'Run the installed command from Program Files\LocalVpnGuard.' }
$state = Join-Path $root 'state'
$core = Join-Path $root 'vpn-guard-core.exe'
$trial = Join-Path $state 'trial'
$tested = Join-Path $state 'trial-tested'
$probe = Join-Path $state 'watchdog-probe'
$liveConfig = Join-Path $state 'vpn-guard.conf'
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdministrator = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not [Environment]::Is64BitProcess) { throw 'Use native 64-bit PowerShell.' }
if ($Command -notin @('status','logs') -and -not $isAdministrator -and -not $identity.IsSystem) {
    throw 'Open an elevated PowerShell prompt.'
}

function Invoke-Core {
    & $core @args
    if ($LASTEXITCODE -ne 0) { throw "VPN Guard core failed with exit code $LASTEXITCODE." }
}

function Assert-Service {
    $installed = Get-CimInstance Win32_Service -Filter "Name='VpnGuard'"
    if (-not $installed -or $installed.PathName -ine ('"' + $core + '" service') -or
        $installed.StartName -ne 'LocalSystem') {
        throw 'The installed VPN Guard service is missing or has unexpected ownership.'
    }
}

function Assert-NetworkScope {
    if (Get-NetAdapterBinding -Name '*' -ComponentID vms_pp -ErrorAction SilentlyContinue | Where-Object Enabled) {
        throw 'An active Hyper-V external switch binding is outside the enforcement scope.'
    }
    $sharing = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
    if ($sharing -and $sharing.Status -eq 'Running') {
        throw 'Internet Connection Sharing is running. This tool covers a non-forwarding desktop.'
    }
    if (Get-NetIPInterface -IncludeAllCompartments | Where-Object Forwarding -eq 'Enabled') {
        throw 'IP forwarding is enabled. This tool covers a non-forwarding desktop.'
    }
}

function With-LifecycleLock([scriptblock]$Action) {
    $path = Join-Path $state 'command.lock'
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    $stream = $null
    while (-not $stream) {
        try {
            $stream = [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        } catch [IO.IOException] {
            if ([DateTime]::UtcNow -ge $deadline) { throw }
            Start-Sleep -Milliseconds 200
        }
    }
    try { & $Action } finally { $stream.Dispose() }
}

function Get-GuardEvents([int]$Count) {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'VpnGuard' } -MaxEvents $Count -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, LevelDisplayName, @{ Name = 'Message'; Expression = { ($_.Properties | ForEach-Object Value) -join ' ' } }
}

function Clear-Trial {
    foreach ($file in @($trial, $tested, $probe)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) { Unregister-ScheduledTask -InputObject $task -Confirm:$false }
}

function Stop-GuardService {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') {
        if ($service.Status -ne 'StopPending') {
            & $sc stop $serviceName | Out-Null
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) { throw 'Could not stop the VPN Guard service.' }
        }
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
}

function Disable-Guard {
    Invoke-Core disarm
    Stop-GuardService
    Clear-Trial
}

function New-Backup {
    $folder = Join-Path $state ('backup-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))
    New-Item -ItemType Directory -Path $folder | Out-Null
    Copy-Item -LiteralPath $liveConfig -Destination (Join-Path $folder 'vpn-guard.conf')
    Get-CimInstance Win32_Service -Filter "Name='VpnGuard' OR Name='BFE' OR Name='MpsSvc'" |
        Select-Object Name, StartMode, State, PathName | Export-Clixml -LiteralPath (Join-Path $folder 'services.xml')
    Get-NetRoute -AddressFamily IPv4,IPv6 | Export-Clixml -LiteralPath (Join-Path $folder 'routes.xml')
    Get-DnsClientServerAddress | Export-Clixml -LiteralPath (Join-Path $folder 'dns.xml')
    $wfp = Join-Path $folder 'wfp-state.xml'
    & (Join-Path $env:SystemRoot 'System32\netsh.exe') wfp show state "file=$wfp" | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wfp)) { throw 'WFP backup failed.' }
    Write-Output "Protected backup: $folder"
}

function Start-Watchdog {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        throw 'A watchdog task already exists. Run rollback from the local console before retrying.'
    }
    if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
    $at = (Get-Date).AddMinutes($TrialMinutes)
    $action = New-ScheduledTaskAction -Execute $powerShell -Argument (
        '-NoLogo -NoProfile -NonInteractive -File "' + (Join-Path $root 'vpn-guard.ps1') + '" watchdog')
    $triggers = @(
        (New-ScheduledTaskTrigger -Once -At $at -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 1)),
        (New-ScheduledTaskTrigger -AtStartup)
    )
    $owner = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settingsParams = @{
        StartWhenAvailable = $true; AllowStartIfOnBatteries = $true; DontStopIfGoingOnBatteries = $true
        WakeToRun = $true; MultipleInstances = 'IgnoreNew'; ExecutionTimeLimit = (New-TimeSpan -Minutes 2)
    }
    $settings = New-ScheduledTaskSettingsSet @settingsParams
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggers -Principal $owner -Settings $settings | Out-Null
    Start-ScheduledTask -TaskName $taskName
    # The probe can acknowledge immediately. A task may only change policy with an active trial.
    $limit = [DateTime]::UtcNow.AddSeconds(25)
    while (-not (Test-Path -LiteralPath $probe) -and [DateTime]::UtcNow -lt $limit) {
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-Path -LiteralPath $probe)) { throw 'The independent SYSTEM watchdog did not acknowledge its preflight.' }
    Remove-Item -LiteralPath $probe -Force
    [IO.File]::WriteAllText($trial, $at.ToUniversalTime().ToString('o'))
}

function Assert-TrialAvailable {
    if (-not (Test-Path -LiteralPath $trial)) { throw 'There is no active firewall trial.' }
    $expiry = [DateTimeOffset]::ParseExact([IO.File]::ReadAllText($trial), 'o', [Globalization.CultureInfo]::InvariantCulture)
    if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'The watchdog deadline has passed.' }
    if (-not (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) {
        throw 'The independent rollback task is missing.'
    }
}

switch ($Command) {
    'install' {
        Assert-Service
        Write-Output "Already installed at $root. Use the repository Install.ps1 to stage a new installation."
    }
    'status' {
        Get-Service -Name $serviceName, BFE | Format-Table Name, Status, StartType
        if ($isAdministrator) { Invoke-Core status }
        else { Write-Output 'Run status from an elevated console for WFP integrity and route details.' }
        Get-GuardEvents 1 | Format-List
    }
    'logs' { Get-GuardEvents 30 | Format-List }
    'doctor' {
        Assert-Service
        Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture
        Get-CimInstance Win32_Service -Filter "Name='VpnGuard' OR Name='BFE' OR Name='MpsSvc' OR Name='SharedAccess' OR Name='OpenVPNService'" |
            Select-Object Name, State, StartMode
        Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
        Get-NetAdapter -IncludeHidden | Select-Object InterfaceGuid, ifIndex, Name, InterfaceDescription, Status, HardwareInterface
        Get-NetIPInterface -IncludeAllCompartments | Where-Object Forwarding -eq 'Enabled' |
            Select-Object InterfaceAlias, ifIndex, AddressFamily, CompartmentId, Forwarding
        Get-NetRoute -AddressFamily IPv4,IPv6 | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','2000::/4','3000::/4') |
            Select-Object DestinationPrefix, ifIndex, NextHop, RouteMetric
        Get-DnsClientServerAddress | Select-Object InterfaceAlias, AddressFamily, ServerAddresses
        Invoke-Core validate
        Invoke-Core status
        if (-not (Test-Path -LiteralPath (Join-Path $state 'enabled'))) { Invoke-Core preflight }
    }
    'enable' {
        Assert-Service
        With-LifecycleLock {
            if (Test-Path -LiteralPath (Join-Path $state 'enabled')) {
                Start-Service -Name $serviceName
                Invoke-Core status
                return
            }
            if (-not $ApproveLiveChange) { throw 'Use enable -ApproveLiveChange from the local console to authorize the timed live trial.' }
            Assert-NetworkScope
            Invoke-Core preflight
            New-Backup
            if (Test-Path -LiteralPath $trial) { throw 'An earlier trial is pending. Run rollback before retrying.' }
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { throw 'An earlier watchdog is present. Run rollback before retrying.' }
            try {
                Start-Watchdog
                Invoke-Core arm
                Start-Service -Name $serviceName
                Assert-TrialAvailable
                Write-Output 'Trial active. Run test and confirm before the local deadline. Offline recovery: vpn-guard.cmd rollback'
            } catch {
                if (Test-Path -LiteralPath $trial) { Disable-Guard }
                else { Clear-Trial }
                throw
            }
        }
    }
    'test' {
        if (-not $ProbeUri -or $ProbeUri.Scheme -ne 'https' -or -not $ProbeUri.IsWellFormedOriginalString()) {
            throw 'Provide an HTTPS probe URL you control with -ProbeUri.'
        }
        With-LifecycleLock {
            if (Test-Path -LiteralPath $tested) { Remove-Item -LiteralPath $tested -Force }
            Invoke-Core require-tunnel
            $request = [Net.HttpWebRequest]::Create($ProbeUri)
            $request.Proxy = $null
            $request.Timeout = 10000
            $request.AllowAutoRedirect = $false
            $response = $request.GetResponse()
            try {
                if ([int]$response.StatusCode -lt 200 -or [int]$response.StatusCode -ge 300) { throw 'HTTPS connectivity probe did not return 2xx.' }
            } finally { $response.Dispose() }
            Invoke-Core require-tunnel
            if (Test-Path -LiteralPath $trial) {
                Assert-TrialAvailable
                [IO.File]::WriteAllText($tested, [IO.File]::ReadAllText($trial))
            }
            Write-Output 'Connected HTTPS probe passed. Physical-egress capture and transition checks are separate.'
        }
    }
    'confirm' {
        With-LifecycleLock {
            Assert-TrialAvailable
            if (-not $PacketCaptureVerified -or -not (Test-Path -LiteralPath $tested) -or
                ([IO.File]::ReadAllText($tested) -ne [IO.File]::ReadAllText($trial))) {
                throw 'Complete test and verify the trial capture before using confirm -PacketCaptureVerified.'
            }
            Invoke-Core require-tunnel
            Assert-TrialAvailable
            Clear-Trial
            Write-Output 'Trial confirmed. Persistent WFP protection remains armed.'
        }
    }
    'reload' {
        Assert-Service
        With-LifecycleLock {
            if (Test-Path -LiteralPath $trial) { throw 'Finish the current trial before replacing configuration.' }
            if ($Config) {
                $source = (Resolve-Path -LiteralPath $Config).Path
                $candidate = Join-Path $state ('candidate-' + [Guid]::NewGuid().ToString('N'))
                try {
                    Copy-Item -LiteralPath $source -Destination $candidate
                    Invoke-Core validate $candidate
                    [IO.File]::Replace($candidate, $liveConfig, (Join-Path $state 'vpn-guard.conf.previous'))
                } finally {
                    if (Test-Path -LiteralPath $candidate) { Remove-Item -LiteralPath $candidate -Force }
                }
            } else {
                Invoke-Core validate
            }
            if (Test-Path -LiteralPath (Join-Path $state 'enabled')) {
                Start-Service -Name $serviceName
                & $sc control $serviceName paramchange
                if ($LASTEXITCODE -ne 0) { throw 'Could not request an immediate reload. The service also reconciles periodically.' }
            }
        }
    }
    { $_ -in 'rollback','disable' } {
        Assert-Service
        With-LifecycleLock { Disable-Guard }
    }
    'uninstall' {
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { Assert-Service }
        With-LifecycleLock {
            Disable-Guard
            Invoke-Core purge
            if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
                & $sc delete $serviceName
                if ($LASTEXITCODE -ne 0) { throw 'Could not remove the VPN Guard service.' }
            }
            if ([Diagnostics.EventLog]::SourceExists($serviceName)) { Remove-EventLog -Source $serviceName }
        }
        $archive = Join-Path (Split-Path -Parent $root) ('LocalVpnGuard-archive-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))
        Move-Item -LiteralPath $state -Destination $archive
        Remove-Item -LiteralPath $root -Recurse -Force
        Write-Output "Uninstalled. Protected backups and configuration archived at $archive."
    }
    'watchdog' {
        if (-not $identity.IsSystem) { throw 'Only the SYSTEM account may run the watchdog.' }
        if (-not (Test-Path -LiteralPath $trial)) {
            [IO.File]::WriteAllText($probe, [DateTime]::UtcNow.ToString('o'))
            return
        }
        With-LifecycleLock {
            if (Test-Path -LiteralPath $trial) {
                Disable-Guard
                Write-EventLog -LogName Application -Source VpnGuard -EventId 1001 -EntryType Warning -Message 'The independent trial watchdog restored the original firewall policy.'
            }
        }
    }
}
