# Windows acceptance tests

Use a disposable Windows machine or VM with a local console. Record Windows and OpenVPN builds, driver, adapter GUIDs and endpoint. Capture physical egress on Windows with pktmon and at an external gateway or receiver.

1. Check doctor and confirm its uncommitted WFP operation leaves existing policy intact. Capture before and during the approved live trial.
2. Run Probe-Egress.ps1 with -IPv4, -IPv6 and -DnsServer pointing at receivers you control. Hold pre-existing TCP and UDP flows open. Include attempts to the VPN peer tuple from a different executable. Use a second TLS probe through the tunnel. Confirm physical egress contains only sanctioned traffic.
3. Repeat through disconnect, reconnect, client termination, monitor termination, same-GUID return, new-GUID reconfiguration, peer rotation, Wi-Fi roaming, Ethernet and tethering. Include IPv4-only and dual-stack VPN configurations. Verify direct IPv4, IPv6, and DNS attempts via the capture and external receiver.
4. Cover invalid config, unrelated firewall policies, filter drift, sleep/wake, and approved cold boot and Fast Startup. Treat BFE failure as a separate test with local recovery prepared.
5. Let the watchdog expire with the console closed. Verify that the original effective policy is restored. Test explicit offline rollback and repeated install/uninstall. Confirm unrelated WFP objects remain.
6. Record pass, fail or not executed for each test and attach timestamps and packet evidence. Confirm the initial trial only after the tested transitions satisfy the policy.
