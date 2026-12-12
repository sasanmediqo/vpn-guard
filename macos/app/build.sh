#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source=$(cd "$here/.." && pwd)
dist="$source/dist"
mkdir -p "$dist"
work=$(mktemp -d "$dist/.build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/VPN Guard Setup.app"
contents="$app/Contents"
resources="$contents/Resources/guard"
mkdir -p "$contents/MacOS" "$resources/bin" "$resources/config" "$resources/launchd"
sdk=$(xcrun --sdk macosx --show-sdk-path)
for arch in arm64 x86_64; do
    xcrun swiftc -parse-as-library -O -module-cache-path "$work/module-cache" -sdk "$sdk" -target "$arch-apple-macos13.0" "$here/VpnGuard.swift" -o "$work/gui-$arch"
    xcrun clang -arch "$arch" -mmacosx-version-min=13.0 -std=c11 -Wall -Wextra -Werror -O2 \
        "$source/bin/route-watch.c" -o "$work/route-watch-$arch"
done
lipo -create "$work/gui-arm64" "$work/gui-x86_64" -output "$contents/MacOS/VpnGuardSetup"
lipo -create "$work/route-watch-arm64" "$work/route-watch-x86_64" -output "$resources/bin/route-watch"
cp -p "$source/setup.sh" "$resources/"
cp -p "$source/bin/vpn-guard" "$resources/bin/"
cp -p "$source/config/pf-anchor.conf" "$resources/config/"
cp -p "$source/launchd/"*.plist "$resources/launchd/"
cp "$here/Info.plist" "$contents/Info.plist"
chmod 755 "$contents/MacOS/VpnGuardSetup" "$resources/bin/route-watch"
codesign --force --sign - "$resources/bin/route-watch"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
archive="$work/VPN-Guard-Setup-macOS.zip"
ditto -c -k --keepParent "$app" "$archive"
mv -f "$archive" "$dist/VPN-Guard-Setup-macOS.zip"
printf '%s\n' "$dist/VPN-Guard-Setup-macOS.zip"
