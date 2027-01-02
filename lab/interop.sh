#!/bin/sh
# Test-only independent reference peer. No OS adapter, privilege or real keys.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/veilnet-interop.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$root"
cp package.blood profile.blood handshake.blood transport.blood udp.blood exchange.blood "$work/"
cp lab/interop/peer.blood.in "$work/main.blood"
cp lab/interop/go.mod lab/interop/go.sum lab/interop/reference.go "$work/"
cd "$work"
"$root/tools/blood-dev" build -o ./peer
go build -mod=readonly -o reference reference.go
for mode in plain psk cookie; do
    printf 'Loopback WireGuard: %s\n' "$mode"
    case $mode in
        plain) ./reference ./peer ;;
        *) ./reference ./peer "$mode" ;;
    esac
done
