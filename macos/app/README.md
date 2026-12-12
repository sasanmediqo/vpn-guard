# Graphical setup for macOS

The app supports macOS 13 or later on Apple silicon and Intel. End users need the app bundle and a supported VPN profile. The bundle contains the route watcher and requires no compiler on the installation machine.

1. Download the [macOS setup ZIP](https://github.com/sasanmediqo/vpn-guard/releases/download/macos-gui-v0.1.0/VPN-Guard-Setup-macOS.zip). Unzip the package and open **VPN Guard Setup.app**.
2. Connect your VPN and click **Set Up VPN Guard**. Enter the server address and port as shown in your VPN profile, choose UDP or TCP, then approve the macOS administrator prompt.
3. If you are ready to verify physical egress, click **Start Safety Trial**. Click **Restore Internet** to roll back immediately, or let the trial expire. Use **Keep Protection** only after verifying [the live tests](../tests/ACCEPTANCE.md).

The app must be able to identify the VPN through macOS. Provider-specific profile discovery, DNS bootstrap and proxy-only clients are outside its scope.

## Package from source

Run the following from the repository root on a Mac with the Xcode Command Line Tools:

    ./macos/app/build.sh

The script produces macos/dist/VPN-Guard-Setup-macOS.zip with a universal app and a universal helper. It uses an ad hoc signature for local builds. Public downloads require Developer ID signing and notarization for normal Gatekeeper handling.

## Verification

The universal app and helper built successfully, and both architectures and the bundle signature were checked after extracting the final ZIP. The app opened on macOS 15.3 (Apple silicon). Clicking setup when macOS could not identify the tunnel produced the expected error before staging or applying rules. Intel runtime launch, successful elevated installation, and live packet and rollback tests remain unverified. The prerelease has an ad hoc signature and is not notarized. Gatekeeper may require explicit approval before opening the downloaded app. See [Apple's guidance](https://support.apple.com/en-us/102445).
