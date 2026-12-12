# VPN Guard for macOS

PF and launchd implementation for an isolated Mac with Apple's stock main PF configuration. The guard supports a macOS Network Extension VPN that reports a connected service and exact utun interface through scutil, has a stable VPN-assigned IPv4 address, and uses a pinned IPv4 peer. Route and address checks never probe the internet. The physical uplink and tunnel currently carry IPv4 only under this policy. PF blocks IPv6 on every non-loopback interface.

For setup without Terminal at install time, [open the bundled macOS app](app/README.md). The app groups setup, the timed trial and offline recovery in one window.

For guided staging, connect your VPN and run `./setup.sh` from this directory. Setup checks the reported tunnel and asks for the server IPv4 address, port and protocol. The steps below cover manual staging.

Prepare a private configuration from config/vpn-guard.conf. Connect the VPN and check the service UUID, reported InterfaceName, tunnel IPv4 and the exact transport IP, port and protocol using the VPN client's own profile. Hostname bootstrap, endpoint discovery, LAN exceptions and proxy-only profiles are unsupported.

    sudo ./bin/vpn-guard install ./vpn-guard.conf
    sudo /usr/local/sbin/vpn-guard doctor

Staging installs files without activating the firewall. Xcode Command Line Tools are required to build the route watcher. Initial activation requires PF disabled, an empty state table, and the stock Apple filter layout. The tool refuses to flush other owners' states or overwrite customized rules. The guard's first quick anchor makes terminal decisions for traffic it sees. Apple and application anchors remain loaded, but their filter decisions are not evaluated for packets decided by the guard. Use a dedicated target for acceptance testing.

From an elevated local console, after setting up physical and external packet capture:

    sudo /usr/local/sbin/vpn-guard enable --approve-live
    sudo /usr/local/sbin/vpn-guard test
    sudo /usr/local/sbin/vpn-guard confirm --capture-verified

Confirm only after the packet tests pass. The independent recovery job reverts an unconfirmed trial after roughly ten minutes. Offline manual recovery:

    sudo /usr/local/sbin/vpn-guard rollback

Other commands include status, logs, disable, reload with an optional replacement config path, and uninstall. Rollback restores the backed-up main filter configuration and releases only the guard's enable reference. Do not reboot during an unconfirmed trial. [Acceptance tests and local results](tests/ACCEPTANCE.md).
