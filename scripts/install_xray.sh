#!/usr/bin/env bash
# Install the official XTLS Xray-core binary (pinned version,
# SHA-256 verified against the upstream release digest) as the
# xhttp sidecar core. sing-box has no xhttp transport, so xhttp
# inbounds are served by xray on loopback behind nginx; every
# other protocol stays on sing-box.
# Usage: install_xray.sh [dest]   (default /opt/vireon/xray)
set -euo pipefail

VERSION="26.11.9"
dest="${1:-/opt/vireon/xray}"

case "$(uname -m)" in
    x86_64|amd64) asset="Xray-linux-64.zip"
        sha256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    aarch64|arm64) asset="Xray-linux-arm64-v8a.zip"
        sha256=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

if [ -x "$dest" ] && "$dest" version 2>/dev/null | grep -q "Xray ${VERSION}"; then
    echo "xray ${VERSION} already installed: $dest"
    exit 0
fi

url="https://github.com/XTLS/Xray-core/releases/download/v${VERSION}/${asset}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 -o "$tmp/xray.zip" "$url"
echo "${sha256}  $tmp/xray.zip" | sha256sum --check --quiet
# Extract only the binary; geoip/geosite data files are not needed
# for a freedom-outbound sidecar and keep the install light.
if command -v unzip >/dev/null 2>&1; then
    unzip -o -q "$tmp/xray.zip" xray -d "$tmp"
else
    python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract("xray", sys.argv[2])' \
        "$tmp/xray.zip" "$tmp"
fi
mkdir -p "$(dirname "$dest")"
install -m 0755 "$tmp/xray" "$dest"
"$dest" version | head -1
echo "installed: $dest"
