#!/usr/bin/env bash
# Install amneziawg-go + awg tools from official Amnezia sources,
# pinned to exact tags/commits (upstream publishes no release
# binaries, source build only). Needs Go >= 1.24 and git on the
# server. Usage: install_amneziawg.sh [dest_dir]  (default /opt/vireon)
set -euo pipefail

GO_TAG="v3.1.20260814"
GO_COMMIT="1b86b2ae0e493e7ea93f8c1a0f0cb6735b1551f1"
TOOLS_TAG="v3.1.20260812"
TOOLS_COMMIT="ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"
dest="${1:-/opt/vireon}"
mkdir -p "$dest"

if [ -x "$dest/amneziawg-go" ] && [ -x "$dest/awg" ]; then
    echo "amneziawg already installed in $dest"
    "$dest/amneziawg-go" --version || true
    exit 0
fi
command -v git >/dev/null || { echo "git required" >&2; exit 1; }
command -v go >/dev/null || { echo "go >= 1.24 required to build amneziawg-go" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

git clone --quiet --depth 1 --branch "$GO_TAG" \
    https://github.com/amnezia-vpn/amneziawg-go.git "$tmp/awg-go"
[ "$(git -C "$tmp/awg-go" rev-parse HEAD)" = "$GO_COMMIT" ] || {
    echo "amneziawg-go commit mismatch for $GO_TAG" >&2; exit 1; }
(cd "$tmp/awg-go" && CGO_ENABLED=0 go build -trimpath -o "$tmp/amneziawg-go" .)
install -m 0755 "$tmp/amneziawg-go" "$dest/amneziawg-go"

git clone --quiet --depth 1 --branch "$TOOLS_TAG" \
    https://github.com/amnezia-vpn/amneziawg-tools.git "$tmp/awg-tools"
[ "$(git -C "$tmp/awg-tools" rev-parse HEAD)" = "$TOOLS_COMMIT" ] || {
    echo "amneziawg-tools commit mismatch for $TOOLS_TAG" >&2; exit 1; }
make -C "$tmp/awg-tools/src" --quiet
install -m 0755 "$tmp/awg-tools/src/wg" "$dest/awg"

"$dest/amneziawg-go" --version || true
echo "installed: $dest/amneziawg-go $dest/awg"
