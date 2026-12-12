# VPN Guard for Windows

A native WFP kill switch for a non-forwarding Windows desktop running OpenVPN Community. Build targets are x64 and ARM64. The implementation targets OpenVPN user-mode transport, a routed TAP-Windows6 or Wintun adapter, and one pinned IPv4 server address, port and protocol. Use a full-tunnel profile, disable DCO, and configure VPN DNS. The physical uplink must support IPv4. WireGuard, OpenVPN Connect, IKEv2, external Hyper-V switches, ICS and guest networking require separate validation or implementation.

## Build and install

For guided staging, connect OpenVPN and run `.\scripts\Setup.ps1` from an elevated native x64 or ARM64 Visual Studio Tools PowerShell prompt in this directory. Setup builds the executable if needed, detects the routed adapter, asks for the server IPv4 address, port and protocol, and runs diagnostics. The manual procedure follows.

Open a Visual Studio Native Tools PowerShell prompt for x64 or ARM64, with the Windows SDK installed. From this directory:

    .\scripts\Build.ps1
    Copy-Item .\config\vpn-guard.example.conf .\vpn-guard.conf
    Get-NetAdapter -IncludeHidden | Select-Object Name, InterfaceGuid, InterfaceDescription, ifIndex, Status
    Get-Process openvpn | Select-Object Id, Path

Connect OpenVPN. Match the VPN adapter against its profile and routes. Fill in the configuration in UTF-8 without a BOM, using the literal peer from the OpenVPN profile. From elevated native Windows PowerShell:

    .\scripts\Install.ps1 -Config .\vpn-guard.conf
    $guard = Join-Path $env:ProgramFiles 'LocalVpnGuard\vpn-guard.cmd'
    & $guard doctor

Installation stages the files and registers the service. Doctor submits the candidate WFP rules in a transaction that is aborted. Neither step activates the policy.

## Trial and recovery

Use a local elevated console and start capture on the physical uplink and an external receiver. Authorize the live trial explicitly:

    & $guard enable -ApproveLiveChange -TrialMinutes 10
    & $guard status
    & $guard test -ProbeUri https://probe.example.test/

Replace the example with an HTTPS endpoint you control. The trial saves protected WFP, route, DNS and service snapshots. Before enabling filters, it verifies that an independent SYSTEM scheduled task can run. The task rolls back an unconfirmed trial at the deadline or on startup.

Complete the checks in [the acceptance runbook](tests/ACCEPTANCE.md), reconnect, and repeat the HTTPS probe. Confirm only after verifying the capture:

    & $guard confirm -PacketCaptureVerified

From the local elevated console, offline recovery is:

    & "$env:ProgramFiles\LocalVpnGuard\vpn-guard.cmd" rollback

If script execution is unavailable, use the native recovery entry point. It requires BFE.

    & "$env:ProgramFiles\LocalVpnGuard\vpn-guard-core.exe" disarm

The CLI also supports status, doctor, logs, disable, reload, and uninstall. Run reload with -Config and a validated replacement file when the pinned endpoint or adapter GUID changes. Uninstall archives protected configuration and backups under Program Files and removes owned filters, the service, and installed files. Enable the OpenVPN profile independently at boot if unattended reconnection is required.

See [security boundaries](SECURITY.md) and [test results](tests/RESULTS.md).
