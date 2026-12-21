#!/usr/bin/env bash
# Install the official shadowsocks/v2ray-plugin binary (pinned
# version, SHA-256 verified) for the SS-over-WS server side.
# Usage: install_v2ray_plugin.sh [dest]   (default /opt/vireon/v2ray-plugin)
set -euo pipefail

VERSION="1.5.0"
dest="${1:-/opt/vireon/v2ray-plugin}"

case "$(uname -m)" in
    x86_64|amd64) arch=amd64
        sha256=f326c48a0f91f8ab536a864c6a2dba6b587ea1df537b2c43af0bfb7922ed05c4 ;;
    aarch64|arm64) arch=arm64
        sha256=96870e810a548e4f7e186016b1df76b24b59a60ffd9cd852586ef830479aeff6 ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

url="https://github.com/shadowsocks/v2ray-plugin/releases/download/v${VERSION}/v2ray-plugin-linux-${arch}-v${VERSION}.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 -o "$tmp/plugin.tar.gz" "$url"
echo "${sha256}  $tmp/plugin.tar.gz" | sha256sum --check --quiet
tar -xzf "$tmp/plugin.tar.gz" -C "$tmp" "v2ray-plugin_linux_${arch}"
mkdir -p "$(dirname "$dest")"
install -m 0755 "$tmp/v2ray-plugin_linux_${arch}" "$dest"
"$dest" -version
echo "installed: $dest"
