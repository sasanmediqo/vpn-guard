# Security boundaries

The persistent provider and sublayer own blocking rules at outbound IPv4/IPv6 packet and transport layers, ALE connect and receive/accept, and IP forwarding. Separate WFP boot-time filters apply an IP packet and forwarding baseline. Loopback and scoped exceptions use soft permits. The code leaves the Windows firewall configuration and unrelated WFP objects in place.

The monitor uses a dynamic session. Temporary permits depend on the session, while the persistent baseline is independent of the monitor. The monitor reconciles on IP Helper and power events with a five-second fallback. An error closes its dynamic session. The adapter is checked by GUID, exact description, driver service, route evidence and a running OpenVPN process. WFP rules use the applicable interface and compartment identifiers. These checks do not establish that TLS completed. The VPN profile authenticates the server.

The peer exception matches its exact IPv4 address, interface, port and protocol across applicable layers, with the executable identity at ALE. IPv6 permission applies only to the configured tunnel with verified routes. Optional DHCPv4 permits broadcasts on UDP 68 to 67 and matching replies, scoped to the Windows DHCP service at ALE. IPv6 on the uplink, unicast DHCP renewal, LAN access, dynamic endpoint discovery and DNS bootstrap are outside the policy. ARP and other link-layer traffic are below these filters.

The service uses LocalSystem for WFP management. Privileged files and state are administrator-writable. State and WFP objects are restricted to SYSTEM and Administrators. The tool sends no telemetry, and explicit test commands send probes only to the destinations the operator supplies.

Filter store integrity is distinct from observed enforcement. Test layer arbitration with managed or third-party policy, existing flows, packet injection and fragmentation, early boot, Fast Startup, BFE interruption, sleep and rapid interface reuse. Windows administrators and privileged drivers can change enforcement. Bridged guests, direct device access, WSL and containers can have separate egress paths. Do not deploy when an in-scope path has unverified coverage.

- [WFP object lifetimes and transactions](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
- [WFP conditions by layer](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)
- [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)
