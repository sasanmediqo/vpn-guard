#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077

here=$(cd "$(dirname "$0")" && pwd)
fail() { printf '%s\n' "$*" >&2; exit 1; }
detect_only=false
if [[ ${1:-} == --detect ]]; then detect_only=true; fi
if ! $detect_only; then
    [[ -t 0 ]] || fail 'Run this setup in Terminal so it can ask for your VPN server details.'
fi
[[ $(uname -s) == Darwin ]] || fail 'Run this setup on macOS.'
if ! $detect_only; then
    xcode-select -p >/dev/null 2>&1 || fail 'Install the Xcode Command Line Tools with xcode-select --install, then rerun setup.'
fi

services=$(scutil --nc list | awk '$2 == "(Connected)" {print $3}')
count=$(printf '%s\n' "$services" | awk 'NF {n++} END {print n+0}')
if [[ $count != 1 ]]; then
    scutil --nc list
    fail 'Connect exactly one VPN that macOS shows as Connected, then rerun setup.'
fi
[[ $services =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] || fail 'Could not read the connected service UUID.'
report=$(scutil --nc status "$services")
tunnel=$(awk '$1 == "InterfaceName" && $2 == ":" {print $3}' <<< "$report" | sort -u)
[[ $report == Connected$'\n'* && $tunnel =~ ^utun[0-9]+$ ]] || fail 'The VPN did not report a verifiable tunnel interface. See macos/README.md.'
addresses=$(ifconfig "$tunnel" | awk '$1 == "inet" {print $2}' | sort -u)
[[ $(printf '%s\n' "$addresses" | awk 'NF {n++} END {print n+0}') == 1 ]] || fail 'The tunnel needs exactly one reported IPv4 address for guided setup. See macos/README.md.'
for destination in 1.0.0.1 208.67.222.222; do
    interface=$(route -n get -inet "$destination" 2>/dev/null | awk '$1 == "interface:" {print $2}')
    [[ $interface == "$tunnel" ]] || fail 'The VPN routes could not be verified. Connect a full-tunnel profile and retry.'
done
if $detect_only; then
    printf '%s\n' "$services" "$tunnel" "$addresses"
    exit 0
fi
printf 'Detected VPN tunnel %s with IPv4 address %s. Read the following values from your VPN profile.\n' "$tunnel" "$addresses"

read -r -p 'VPN server IPv4 address: ' peer
[[ $peer =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || fail 'Enter a literal IPv4 address.'
for octet in "${BASH_REMATCH[@]:1}"; do (( octet < 256 )) || fail 'Enter a valid IPv4 address.'; done
[[ $peer != 0.* && $peer != 127.* && $peer != 169.254.* ]] && (( ${peer%%.*} < 224 )) || fail 'Enter a non-loopback unicast VPN peer.'
interface=$(route -n get -inet "$peer" 2>/dev/null | awk '$1 == "interface:" {print $2}') || fail 'No route to the VPN server.'
[[ $interface =~ ^en[0-9]+$ ]] || fail 'The VPN server must have a route over the physical uplink.'
read -r -p 'VPN server port: ' port
[[ $port =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || fail 'Enter a port from 1 to 65535.'
read -r -p 'VPN protocol (udp or tcp): ' protocol
[[ $protocol == udp || $protocol == tcp ]] || fail 'Enter udp or tcp.'

config=$(mktemp "${TMPDIR:-/tmp}/vpn-guard-setup.XXXXXXXX")
trap 'rm -f "$config"' EXIT
printf 'service_uuid=%s\nendpoint_ipv4=%s\nendpoint_port=%s\nendpoint_protocol=%s\ntunnel_ipv4=%s\n' \
    "$services" "$peer" "$port" "$protocol" "$addresses" > "$config"
sudo "$here/bin/vpn-guard" install "$config"
sudo /usr/local/sbin/vpn-guard doctor
printf '\nSetup has not activated the kill switch. Follow macos/README.md for the timed trial and rollback.\n'
