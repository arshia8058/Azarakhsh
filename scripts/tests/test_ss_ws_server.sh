#!/usr/bin/env bash
# Static guard: SS-WS must terminate in real v2ray-plugin server
# mode (mux framing), never a plain WebSocket frame pump.
set -euo pipefail
cd "$(dirname "$0")/../.."

grep -q 'exec "$plugin" -server -mode websocket' scripts/ss_ws_server.sh
grep -q 'VIREON_SS_UPSTREAM_PORT' scripts/ss_ws_server.sh
grep -q 'bridge_kind.*v2ray-plugin' backend/src/inbounds.rs
grep -q 'shadowsocks/v2ray-plugin/releases' scripts/install_v2ray_plugin.sh
grep -q 'sha256sum --check' scripts/install_v2ray_plugin.sh
grep -q 'localPort "$port"' scripts/ss_ws_server.sh
grep -q 'remotePort "$upstream"' scripts/ss_ws_server.sh
sh -n scripts/ss_ws_server.sh
bash -n scripts/install_v2ray_plugin.sh
echo "ss_ws_server static tests OK"
