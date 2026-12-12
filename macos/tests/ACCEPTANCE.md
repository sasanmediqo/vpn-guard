# Acceptance and current results

| Check | Result |
|---|---|
| Bash syntax, compiling the route watcher with Clang and warnings as errors, launchd plist lint, read-only PF syntax | Passed on macOS 15.3 arm64 |
| Discovery and VPN identity mapping | Happ is registered but disconnected in scutil; a separate route uses utun54. The connection cannot be attributed from this evidence. |
| Root PF rules and states, installation, activation, rollback and packet tests | Not executed |

On a disposable Mac, start independent physical-egress and external captures before enabling. Keep established traffic running and repeatedly attempt IPv4, IPv6 and DNS connections during connected, disconnect, reconnect, force-quit and monitor crash scenarios. Check interface recreation, peer rotation, Wi-Fi roaming, Ethernet, hotspot, sleep and an approved reboot. Verify exact peer transport, DHCP and tunnel traffic independently. Test invalid configuration, deleted child rules and missing hook. Exercise watchdog expiry after closing the initiating console, manual offline rollback and repeated install/uninstall. Record capture evidence and pass/fail status for every path. A failed HTTP request cannot establish absence of egress.
