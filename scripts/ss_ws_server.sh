#!/bin/sh
# POSIX sh on purpose: deploy/startup may invoke this with `sh`,
# where bashisms (pipefail, [[ ]]) fail.
# AZARAKHSH Shadowsocks-over-WebSocket server side.
#
# Client configs carry SIP003 v2ray-plugin options
# (mode=websocket;host=<domain>;path=<inbound path>;mux=0;tls). The
# matching server side is the REAL v2ray-plugin in server mode with
# -mux 0: clients disagree on the mux default (sing-box defaults mux
# ON, ZedSecure sends non-mux — measured 2026-12-21, server log
# "mux invalid metalen"), so mux=0 is pinned explicitly on BOTH
# sides. A plain WS frame pump into the Shadowsocks inbound would
# still corrupt the AEAD stream (chacha20poly1305 auth failure —
# the config pings, no traffic).
# sing-box cannot terminate this either: its shadowsocks inbound has
# no transport field (verified 1.14.10).
#
# Topology: nginx (TLS, front domain:VIREON_FRONT_PORT) location <path>
#   -> 127.0.0.1:$VIREON_SS_WS_PORT (this script, plain WS)
#   -> 127.0.0.1:$VIREON_SS_UPSTREAM_PORT (direct SS inbound)
#
# Env:
#   VIREON_V2RAY_PLUGIN     binary path (default: PATH, then
#                           /opt/vireon/v2ray-plugin)
#   VIREON_SS_WS_HOST       public domain / Host header (required)
#   VIREON_SS_WS_PATH       WS path (default /vireon-ss for legacy
#                           inbounds; new inbounds use a neutral
#                           /api/v1/<random> path - set this to the
#                           inbound's path from the bridges output)
#   VIREON_SS_WS_PORT       listen port (default 11005)
#   VIREON_SS_UPSTREAM_PORT direct SS inbound port (required)
set -eu

host="${VIREON_SS_WS_HOST:?VIREON_SS_WS_HOST (panel domain) is required}"
upstream="${VIREON_SS_UPSTREAM_PORT:?VIREON_SS_UPSTREAM_PORT (direct SS port) is required}"
path="${VIREON_SS_WS_PATH:-/vireon-ss}"
port="${VIREON_SS_WS_PORT:-11005}"

plugin="${VIREON_V2RAY_PLUGIN:-}"
if [ -z "$plugin" ]; then
    if command -v v2ray-plugin >/dev/null 2>&1; then
        plugin="$(command -v v2ray-plugin)"
    elif [ -x /opt/vireon/v2ray-plugin ]; then
        plugin=/opt/vireon/v2ray-plugin
    else
        echo "v2ray-plugin binary not found; run scripts/install_v2ray_plugin.sh" >&2
        exit 1
    fi
fi

# No -tls here: nginx/Altare domain terminates TLS and proxies the
# plain WebSocket upgrade to this loopback listener.
exec "$plugin" -server -mode websocket -mux 0 \
    -host "$host" -path "$path" \
    -localAddr 127.0.0.1 -localPort "$port" \
    -remoteAddr 127.0.0.1 -remotePort "$upstream"
