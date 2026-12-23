#!/usr/bin/env bash
# Install the official SUDOKU-ASCII/sudoku sidecar binary.
#
# Sudoku in AZARAKHSH is an INDEPENDENT protocol served by the official
# sidecar only -- not sing-box Sudoku and not Xray's incompatible
# Sudoku/finalmask. The upstream binary is GPL-3.0 and is installed
# as a separate executable; no Sudoku code or binary is vendored
# into AZARAKHSH.
#
# Pinned release: v0.5.2-1
# Pinned commit:  b1d1f0e767653d2c70e2ff814a01264c7dedf1f4
# SHA-256 values below were computed from the official GitHub
# release assets for that tag.
#
# Usage: install_sudoku.sh [dest]   (default /opt/vireon/sudoku)
set -euo pipefail

VERSION="0.5.2-1"
COMMIT="b1d1f0e767653d2c70e2ff814a01264c7dedf1f4"
dest="${1:-/opt/vireon/sudoku}"

case "$(uname -m)" in
    x86_64|amd64) asset="sudoku-linux-amd64.tar.gz"
        sha256=87b2330d3202ee74ac49e038249fd14dcf9952a16b25acc3cc42e6d9f7067699 ;;
    aarch64|arm64) asset="sudoku-linux-arm64.tar.gz"
        sha256=0ff368bb6f32a74a462c41a73d9ac7c750d13e5c6b89dd8b717e28f893b70bd5 ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

# Idempotence without executing an unverified binary: a sidecar
# stamp file records the pinned version+commit we installed.
stamp="${dest}.vireon-version"
if [ -x "$dest" ] && [ -f "$stamp" ] && grep -qx "${VERSION} ${COMMIT}" "$stamp"; then
    echo "sudoku ${VERSION} already installed: $dest"
    exit 0
fi

url="https://github.com/SUDOKU-ASCII/sudoku/releases/download/v${VERSION}/${asset}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 -o "$tmp/sudoku.tar.gz" "$url"
echo "${sha256}  $tmp/sudoku.tar.gz" | sha256sum --check --quiet
# Extract only the binary; sample configs/readmes are not needed.
tar -xzf "$tmp/sudoku.tar.gz" -C "$tmp" sudoku
mkdir -p "$(dirname "$dest")"
install -m 0755 "$tmp/sudoku" "$dest"
printf '%s %s\n' "$VERSION" "$COMMIT" > "$stamp"
chmod 0644 "$stamp"
echo "installed: $dest (sudoku ${VERSION}, commit ${COMMIT})"
