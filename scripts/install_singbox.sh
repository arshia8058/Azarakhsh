#!/usr/bin/env bash
# Install the official SagerNet sing-box binary, pinned version +
# SHA-256 verified against the upstream release digest.
# NOTE: official release binaries are built WITHOUT with_v2ray_api;
# scripts/sync_inbounds.py auto-detects that at the check gate and
# strips experimental.v2ray_api (per-user v2ray stats unavailable,
# clash_api presence still works). A custom build WITH the tag
# keeps per-user stats; sync detects it the same way.
# Usage: install_singbox.sh [dest]   (default /opt/vireon/sing-box)
set -euo pipefail

VERSION="1.12.12"
dest="${1:-/opt/vireon/sing-box}"

case "$(uname -m)" in
    x86_64|amd64) asset="sing-box-${VERSION}-linux-amd64.tar.gz"
        sha256=7c103cb2f9a7dc54cb82962043596718ed27989a478d6405f0939a9b775f889f ;;
    aarch64|arm64) asset="sing-box-${VERSION}-linux-arm64.tar.gz"
        sha256=fbdafe76b417ef96abea90d450859db9eb97f411abdf9be7cd7204695892c8f7 ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

if [ -x "$dest" ] && "$dest" version 2>/dev/null | grep -q "sing-box version ${VERSION}"; then
    echo "sing-box ${VERSION} already installed: $dest"
    exit 0
fi

url="https://github.com/SagerNet/sing-box/releases/download/v${VERSION}/${asset}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 -o "$tmp/sing-box.tar.gz" "$url"
echo "${sha256}  $tmp/sing-box.tar.gz" | sha256sum --check --quiet
tar -xzf "$tmp/sing-box.tar.gz" -C "$tmp"
mkdir -p "$(dirname "$dest")"
install -m 0755 "$tmp/sing-box-${VERSION}-linux-"*/sing-box "$dest"
"$dest" version | head -1
echo "installed: $dest"
