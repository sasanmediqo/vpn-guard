# Implement a System-Wide macOS VPN Kill Switch

Act as a senior macOS systems engineer and network security specialist.

Build a production-grade, persistent, system-wide VPN Kill Switch on my Mac using the native macOS Packet Filter (PF), `pfctl`, and `launchd`.

Do not implement this as a simple Wi-Fi toggle or a polling-only solution. Network protection must be enforced at the firewall level.

## 1. Environment Discovery

Before making any system modifications:

- Detect the installed macOS version and hardware architecture.
- Identify all installed and running VPN clients.
- Determine whether the VPN uses WireGuard, OpenVPN, Network Extension, IKEv2, TUN, or a proxy-based architecture.
- Identify the actual VPN tunnel interface.
- Detect VPN server endpoints, IP addresses, ports, and protocols.
- Inspect IPv4 and IPv6 routing tables.
- Inspect physical and virtual network interfaces.
- Inspect existing PF rules, anchors, states, and launch daemons.
- Determine whether the VPN client already supports a reliable system-wide kill switch.

Do not assume that `utun0` belongs to the VPN. macOS creates multiple utun interfaces for unrelated system services.

Use actual system evidence to identify and validate the correct VPN tunnel.

If the VPN is proxy-only, do not treat it as a full-system VPN. Report the limitation and determine whether TUN mode is available.

## 2. Core Requirements

Implement the following behavior:

- Wi-Fi remains enabled at all times.
- Ethernet and other physical network interfaces remain operational.
- All direct internet traffic is blocked by default.
- Internet traffic is allowed only through the verified VPN tunnel.
- When the VPN disconnects, internet access is immediately blocked.
- The VPN client can reconnect while the kill switch remains active.
- Internet access resumes automatically through the VPN after reconnection.
- Protection applies to all applications and background processes.
- Protection applies to both IPv4 and IPv6.
- DNS traffic must not leak outside the VPN.
- Existing direct network connections must not bypass newly applied firewall rules.
- Changing Wi-Fi networks must not disable protection.
- Sleep, wake, logout, and restart must be handled.
- Ethernet, USB tethering, hotspots, and newly discovered interfaces must not bypass protection.

Use a strict fail-closed architecture.

Never temporarily allow unrestricted internet access to establish or restore a VPN connection.

## 3. Firewall Architecture

Use a dedicated PF anchor, such as:

`/etc/pf.anchors/com.local.vpn-guard`

Preserve existing Apple PF rules, anchors, and third-party configurations.

Implement narrowly scoped rules for:

- Loopback traffic.
- Verified VPN tunnel traffic.
- Exact VPN server endpoints, ports, and protocols.
- Essential network configuration traffic, such as DHCP.
- Essential IPv6 neighbor discovery where necessary.

Block everything else by default.

Local network access must be disabled by default, with an explicit optional configuration to enable it.

Do not allow all traffic on interfaces matching `utun*`.

Do not allow unrestricted outbound DNS, HTTPS, or UDP traffic on physical interfaces.

If VPN endpoint resolution requires DNS before connection, implement a narrowly scoped bootstrap mechanism and document its privacy implications.

Handle VPN endpoint rotation and tunnel interface changes without introducing an unrestricted traffic window.

Account for PF state handling, interface binding, rule ordering, quick rules, anchor evaluation, and existing states.

Validate behavior against the actual PF implementation installed on this Mac using local manual pages.

Use atomic ruleset updates wherever supported.

## 4. Persistence and Monitoring

Create a root-owned LaunchDaemon:

`/Library/LaunchDaemons/com.local.vpn-guard.plist`

The service must:

- Start automatically at system boot.
- Run independently of Terminal and user login.
- Monitor VPN connection changes.
- Detect tunnel interface changes.
- Detect network interface and routing changes.
- Handle sleep and wake events.
- Recover from unexpected process termination.
- Detect missing or modified firewall rules.
- Maintain fail-closed protection even if the monitoring process crashes.

Use event-driven monitoring where practical, with lightweight periodic reconciliation as a fallback.

Explicitly evaluate and document any potential protection gap during early system boot.

Do not claim zero leakage unless verified.

## 5. CLI Management Tool

Create a management command named `vpn-guard`.

Support the following commands:

- `sudo vpn-guard install`
- `sudo vpn-guard enable`
- `sudo vpn-guard disable`
- `vpn-guard status`
- `sudo vpn-guard doctor`
- `vpn-guard logs`
- `sudo vpn-guard reload`
- `sudo vpn-guard test`
- `sudo vpn-guard rollback`
- `sudo vpn-guard uninstall`

The status command must display:

- Kill Switch status
- VPN connection status
- Detected VPN client
- Verified tunnel interface
- VPN endpoint
- PF status
- Firewall anchor status
- LaunchDaemon status
- IPv4 protection
- IPv6 protection
- DNS protection
- Internet access state
- Last detected connection change

The disable command must intentionally and safely restore normal internet access without disabling unrelated firewall protections.

## 6. Project Structure

Create a project in `~/vpn-guard` with the following structure:

```text
vpn-guard/
├── bin/
│   └── vpn-guard
├── scripts/
│   ├── install.sh
│   ├── uninstall.sh
│   ├── monitor.sh
│   ├── detect-vpn.sh
│   ├── apply-rules.sh
│   ├── rollback.sh
│   └── test.sh
├── config/
│   ├── vpn-guard.conf
│   └── pf-anchor.conf
├── launchd/
│   └── com.local.vpn-guard.plist
├── tests/
├── README.md
└── SECURITY.md
```

Adjust the internal architecture when necessary based on the actual VPN client and macOS networking behavior.

Prefer native macOS utilities and avoid unnecessary third-party dependencies.

## 7. Safety and Recovery

Before modifying the system:

- Back up all affected configuration files.
- Save the existing PF configuration and relevant runtime state.
- Create a timestamped backup directory.
- Prepare an offline emergency recovery command.
- Install a temporary, independent automatic rollback mechanism before the first live firewall test.
- Validate PF configuration syntax before applying changes.
- Validate LaunchDaemon configuration using `plutil`.
- Verify file ownership and permissions.
- Make installation and uninstallation idempotent.
- Preserve other applications' PF enable references.
- Never globally disable PF or flush unrelated rules as a routine operation.
- Never modify protected system files under `/System/Library`.
- Never disable SIP or Gatekeeper.

If the initial installation fails or connectivity verification cannot complete, automatically roll back to the original configuration.

After successful installation, runtime failures must remain fail-closed rather than silently restoring unrestricted internet access.

Ensure emergency recovery works locally without internet access.

## 8. Testing and Acceptance Criteria

Execute and document the following test cases:

1. VPN connected: internet access works through the VPN.
2. VPN disconnected: direct internet access is blocked.
3. VPN reconnecting: only approved connection-establishment traffic is allowed.
4. VPN reconnected: internet access resumes automatically.
5. VPN application force-quit: internet remains blocked.
6. Monitoring process force-quit: firewall protection remains active.
7. VPN tunnel interface changes.
8. VPN endpoint changes.
9. Wi-Fi disconnected and reconnected.
10. Wi-Fi network changed.
11. Ethernet connected.
12. Mobile hotspot connected.
13. Sleep and wake.
14. System restart.
15. IPv4 leak test.
16. IPv6 leak test.
17. DNS leak test.
18. Existing connection bypass test.
19. Unexpected PF rule modification.
20. Invalid configuration handling.
21. Emergency rollback.
22. Repeated installation and uninstallation.

Use packet capture on physical interfaces to verify that no unauthorized internet traffic escapes.

Test continuous connection attempts during VPN disconnect and reconnect transitions to detect race conditions.

Do not rely solely on public IP checks or failed HTTP requests as proof of leak prevention.

Clearly distinguish between passed, failed, and not executed tests.

## 9. Security Requirements

- No hardcoded VPN credentials.
- No collection or transmission of sensitive information.
- No unrestricted network exceptions.
- No unnecessary root privileges.
- Root-owned configuration and executable files.
- No unsafe evaluation of configuration values.
- No world-writable privileged files.
- No silent fallback to unprotected internet.
- Explicit error handling and actionable logging.
- Minimal CPU and memory consumption.

## 10. Independent Review

After implementation, perform an independent security and code review.

Review especially:

- Race conditions
- DNS leaks
- IPv6 leaks
- PF state bypass
- Incorrect utun detection
- Endpoint rotation
- Firewall rule precedence
- LaunchDaemon persistence
- Startup protection gaps
- Privilege escalation risks
- Recovery and rollback reliability

Fix all confirmed issues and rerun affected tests.

## 11. Execution Instructions

Do not just provide example code or a theoretical explanation.

Work directly on this Mac:

1. Inspect the environment.
2. Identify the VPN implementation.
3. Select the appropriate firewall architecture.
4. Create all required files.
5. Perform static validation.
6. Prepare the recovery mechanism.
7. Request explicit approval immediately before applying privileged live firewall changes.
8. Install and activate the solution after approval.
9. Execute available tests.
10. Review and fix confirmed issues.
11. Report the final state and remaining limitations.

Do not reboot the Mac without explicit approval.

If Codex's own network connection may be interrupted, prepare an independent local verification and rollback process before enabling the firewall.

If PF cannot reliably enforce the required behavior with the detected VPN architecture, explain the blocker instead of installing an insecure implementation.

The final deliverable must include a working CLI, persistent protection, documentation, test results, and a verified emergency recovery procedure.