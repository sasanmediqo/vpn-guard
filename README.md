# VPN Guard

VPN Guard is a firewall-based kill switch intended to block direct internet access when a verified VPN tunnel is unavailable. The macOS implementation uses PF and launchd. The Windows implementation uses Windows Filtering Platform and the Service Control Manager.

| Platform | Installation status |
|---|---|
| macOS | Source and installer are available. PF syntax, launchd configuration, and compilation of the route watcher were checked on macOS 15.3 ARM64. Live enforcement and recovery remain unverified. |
| Windows | Source, build and install scripts are available for OpenVPN Community. Windows-native builds, live filtering and rollback remain unverified. |
| Linux | [Implementation brief](prompts/linux.md). There is no Linux installer yet. |

Clone the repository:

    git clone https://github.com/sasanmediqo/vpn-guard.git
    cd vpn-guard

Use a local admin console on a disposable or recoverable system for the first live trial. Have the offline rollback command available before applying firewall changes.

## macOS setup app

[Download the macOS setup app ZIP](https://github.com/sasanmediqo/vpn-guard/releases/download/macos-gui-v0.1.0/VPN-Guard-Setup-macOS.zip) or read the [prerelease notes](https://github.com/sasanmediqo/vpn-guard/releases/tag/macos-gui-v0.1.0). Extract it and open **VPN Guard Setup.app** in Finder.

The graphical setup app groups tunnel detection, installation, a timed safety trial, and restoring internet access in one window. It bundles the route watcher for Apple silicon and Intel, so a person opening the built app does not need developer tools. Use the [app packaging guide](macos/app/README.md) to build it from source. Public distribution requires Developer ID signing and notarization.

## Guided setup

Connect the VPN before starting. The wizard finds the active tunnel and asks for the server IPv4 address, port and protocol. It stages the files and runs diagnostics. Starting the timed firewall trial is a separate step.

| Platform | Run from the repository root |
|---|---|
| macOS with Command Line Tools | `./macos/setup.sh` |
| Windows with Visual Studio C++ Build Tools and Windows SDK | `.\windows\scripts\Setup.ps1` in an elevated native x64 or ARM64 Visual Studio Tools PowerShell prompt |

Use the platform sections below for manual setup, trial activation, and offline recovery.

## Install on macOS

1. Install the Xcode Command Line Tools if Clang is missing. Start with the stock Apple PF configuration, PF disabled and an empty PF state table. The installer expects a Network Extension VPN that reports its exact connected interface and uses a pinned IPv4 peer.
2. Connect the VPN and identify its service and tunnel:

       cd macos
       scutil --nc list
       scutil --nc status '<service UUID>'
       ifconfig '<reported utun interface>'
       cp config/vpn-guard.conf vpn-guard.conf

   Fill in the service UUID, tunnel-assigned IPv4 address, and the VPN server's exact IPv4 address, port and protocol. Obtain the server details from the VPN profile. The current policy blocks IPv6 outside loopback and requires an IPv4 uplink and tunnel.
3. Stage the tool and inspect its status. This does not activate the firewall.

       sudo ./bin/vpn-guard install ./vpn-guard.conf
       sudo /usr/local/sbin/vpn-guard doctor

4. Set up [packet capture and transition tests](macos/tests/ACCEPTANCE.md). From the local console, start the trial:

       sudo /usr/local/sbin/vpn-guard enable --approve-live
       sudo /usr/local/sbin/vpn-guard test

   Once the packet tests pass, confirm the trial:

       sudo /usr/local/sbin/vpn-guard confirm --capture-verified

   An unconfirmed trial rolls back after roughly ten minutes. To recover immediately without internet access:

       sudo /usr/local/sbin/vpn-guard rollback

See the [macOS installation guide](macos/README.md) and [security boundaries](macos/SECURITY.md).

## Install on Windows

1. Open a Visual Studio Native Tools PowerShell prompt targeting x64 or ARM64 with the Windows SDK installed. Use OpenVPN Community in full-tunnel mode with a routed TAP-Windows6 or Wintun adapter, DCO disabled, and a pinned IPv4 server.

       cd windows
       .\scripts\Build.ps1
       Copy-Item .\config\vpn-guard.example.conf .\vpn-guard.conf
       Get-NetAdapter -IncludeHidden | Select-Object Name, InterfaceGuid, InterfaceDescription, ifIndex, Status
       Get-Process openvpn | Select-Object Id, Path

   Connect OpenVPN and fill in the exact executable path, adapter GUID and description, and the peer IP address, port and protocol. Save the config as UTF-8 without a BOM.
2. From an elevated native Windows PowerShell console in the Windows project directory, stage the service and check the candidate policy:

       .\scripts\Install.ps1 -Config .\vpn-guard.conf
       $guard = Join-Path $env:ProgramFiles 'LocalVpnGuard\vpn-guard.cmd'
       & $guard doctor

3. Start [physical-egress and transition tests](windows/tests/ACCEPTANCE.md). From the local console, enable the timed trial and run a probe against an HTTPS endpoint you control:

       & $guard enable -ApproveLiveChange -TrialMinutes 10
       & $guard status
       & $guard test -ProbeUri https://probe.example.test/

   After verifying the capture, confirm with:

       & $guard confirm -PacketCaptureVerified

   To recover offline from an elevated local console:

       & "$env:ProgramFiles\LocalVpnGuard\vpn-guard.cmd" rollback

See the [Windows installation guide](windows/README.md), [security boundaries](windows/SECURITY.md) and [test results](windows/tests/RESULTS.md).
