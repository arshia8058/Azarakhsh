#!/bin/sh
# AmneziaWG server sidecar (Iran/DPI variant of WireGuard).
#
# Plain WireGuard (sing-box, UDP) keeps running untouched; this
# serves the SAME keys/peers with AmneziaWG obfuscation (junk
# packets + handshake padding + magic headers) on its own UDP port
# for carriers that fingerprint/block the plain WG handshake.
# Config comes from the panel via scripts/sync_awg.py (awg0.conf,
# mode 600). With root + /dev/net/tun this runs the amneziawg-go
# TUN sidecar with NAT for the 10.66.0.0/16 peer subnet. Without
# TUN (e.g. Altare sandbox) it falls back to the userspace AWG
# obfuscation proxy (scripts/awg_proxy.py): junk/padding/magic
# headers are stripped and plain WG packets relayed to the sing-box
# WireGuard endpoint — same keys, same amneziawg:// links, no TUN,
# root or NAT needed.
#
# Env:
#   VIREON_AWG_MODE    auto (default) | tun | proxy
#   VIREON_AWG_BIN     amneziawg-go binary (default /opt/vireon/amneziawg-go)
#   VIREON_AWG_TOOL    awg tool (default /opt/vireon/awg)
#   VIREON_AWG_CONFIG  server conf (default ./awg0.conf)
#   VIREON_AWG_IFACE   interface name (default awg0)
#   VIREON_AWG_EGRESS  egress interface for NAT (default: default route)
#   VIREON_WG_UPSTREAM plain WG endpoint for proxy mode (host:port;
#                      default from awg0.conf upstream comment)
set -eu

bin="${VIREON_AWG_BIN:-/opt/vireon/amneziawg-go}"
tool="${VIREON_AWG_TOOL:-/opt/vireon/awg}"
conf="${VIREON_AWG_CONFIG:-./awg0.conf}"
iface="${VIREON_AWG_IFACE:-awg0}"
mode="${VIREON_AWG_MODE:-auto}"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

[ -f "$conf" ] || { echo "awg config not found: $conf (run scripts/sync_awg.py)" >&2; exit 1; }

if [ "$mode" = "proxy" ] || { [ "$mode" = "auto" ] && [ ! -e /dev/net/tun ]; }; then
    echo "amneziawg: no TUN, using userspace AWG proxy -> plain WireGuard"
    VIREON_AWG_CONFIG="$conf" exec python3 "$here/awg_proxy.py"
fi

[ -x "$bin" ] || { echo "amneziawg-go not found: $bin (run scripts/install_amneziawg.sh)" >&2; exit 1; }
[ -x "$tool" ] || { echo "awg tool not found: $tool (run scripts/install_amneziawg.sh)" >&2; exit 1; }
[ -e /dev/net/tun ] || { echo "/dev/net/tun missing: host does not allow TUN (set VIREON_AWG_MODE=proxy)" >&2; exit 1; }

# Clean restart: drop a previous instance of our interface only.
if ip link show "$iface" >/dev/null 2>&1; then
    ip link del "$iface" || true
fi

"$bin" "$iface"
# Address/MTU/peers/obfuscation from the panel-generated conf.
# awg setconf ignores Address/DNS (awg-quick keys); set them here.
addr=$(sed -n 's/^Address *= *//p' "$conf" | head -1)
mtu=$(sed -n 's/^MTU *= *//p' "$conf" | head -1)
"$tool" setconf "$iface" "$conf"
[ -n "$addr" ] && ip address add "$addr" dev "$iface"
[ -n "$mtu" ] && ip link set mtu "$mtu" dev "$iface"
ip link set up dev "$iface"

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
egress="${VIREON_AWG_EGRESS:-$(ip route show default | awk '{print $5; exit}')}"
if [ -n "$egress" ] && command -v iptables >/dev/null 2>&1; then
    iptables -t nat -C POSTROUTING -s 10.66.0.0/16 -o "$egress" -j MASQUERADE 2>/dev/null \
        || iptables -t nat -A POSTROUTING -s 10.66.0.0/16 -o "$egress" -j MASQUERADE
    iptables -C FORWARD -i "$iface" -j ACCEPT 2>/dev/null \
        || iptables -A FORWARD -i "$iface" -j ACCEPT
    iptables -C FORWARD -o "$iface" -j ACCEPT 2>/dev/null \
        || iptables -A FORWARD -o "$iface" -j ACCEPT
fi

echo "amneziawg up: $iface addr=$addr egress=$egress"
"$tool" show "$iface" | head -5
# Keep the process in foreground for the host supervisor/startup:
# amneziawg-go daemonizes itself, so wait on its UAPI socket file.
while ip link show "$iface" >/dev/null 2>&1; do sleep 30; done
echo "amneziawg interface $iface disappeared" >&2
exit 1
