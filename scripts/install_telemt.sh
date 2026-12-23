#!/usr/bin/env bash
# Install the telemt MTProto proxy core (sponsored-channel capable).
#
# MTProto in AZARAKHSH is served by telemt in middle-proxy mode:
# mtg v2 removed adtag support, so it cannot show a sponsored
# channel. telemt is a separate executable (TELEMT Public License 3);
# no telemt code or binary is vendored into AZARAKHSH. Attribution:
# https://github.com/telemt/telemt
#
# Pinned release: 3.5.17. The per-asset .sha256 published with the
# release is downloaded and verified before install (same pattern as
# the official telemt Dockerfile).
#
# Usage: install_telemt.sh [dest]   (default /opt/vireon/telemt)
set -euo pipefail

VERSION="3.5.17"
dest="${1:-/opt/vireon/telemt}"

case "$(uname -m)" in
    x86_64|amd64) asset="telemt-x86_64-linux-musl.tar.gz" ;;
    aarch64|arm64) asset="telemt-aarch64-linux-musl.tar.gz" ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

stamp="${dest}.vireon-version"
if [ -x "$dest" ] && [ -f "$stamp" ] && grep -qx "${VERSION}" "$stamp"; then
    echo "telemt ${VERSION} already installed: $dest"
    exit 0
fi

base="https://github.com/telemt/telemt/releases/download/${VERSION}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 -o "$tmp/telemt.tar.gz" \
    "${base}/${asset}"
curl --fail --location --proto '=https' --tlsv1.2 -o "$tmp/telemt.tar.gz.sha256" \
    "${base}/${asset}.sha256"
(cd "$tmp" && sed 's| .*|  telemt.tar.gz|' telemt.tar.gz.sha256 \
    | sha256sum --check --quiet)
tar -xzf "$tmp/telemt.tar.gz" -C "$tmp"
bin="$(find "$tmp" -maxdepth 2 -type f -name telemt | head -n1)"
[ -n "$bin" ] || { echo "telemt binary not found in archive" >&2; exit 1; }
mkdir -p "$(dirname "$dest")"
install -m 0755 "$bin" "$dest"
printf '%s\n' "$VERSION" > "$stamp"
chmod 0644 "$stamp"
echo "installed: $dest (telemt ${VERSION})"
