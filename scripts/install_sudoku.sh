#!/usr/bin/env bash
# Install the official SUDOKU-ASCII/sudoku sidecar binary.
#
# Sudoku in AZARAKHSH is an INDEPENDENT protocol served by the official
# sidecar only -- not sing-box Sudoku and not Xray's incompatible
# Sudoku/finalmask. The upstream binary is GPL-3.0 and is installed
# as a separate executable; no Sudoku code or binary is vendored
# into AZARAKHSH.
#
# Pinned release: v0.5.2-2
# Pinned commit:  1c3dd09548992194842f394e0155d26ae1847576
# SHA-256 values below were computed from the official GitHub
# release assets for that tag.
#
# Usage: install_sudoku.sh [dest]   (default /opt/vireon/sudoku)
set -euo pipefail

VERSION="0.5.2-2"
COMMIT="1c3dd09548992194842f394e0155d26ae1847576"
dest="${1:-/opt/vireon/sudoku}"

case "$(uname -m)" in
    x86_64|amd64) asset="sudoku-linux-amd64.tar.gz"
        sha256=60d7332cce3e7487d05b053a59e34d757e0aec9641739a16b97a550d13dfb876 ;;
    aarch64|arm64) asset="sudoku-linux-arm64.tar.gz"
        sha256=9359af0ecbb0a13d87243ece4b71671d405b0ff4772a44d764dd9663f2e9b9b4 ;;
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
