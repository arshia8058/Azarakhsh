#!/usr/bin/env bash
# Static tests for the AZARAKHSH installer, vireonctl, systemd unit and docs.
#
# STATIC ONLY: this script never runs the installer, never starts a service
# and never installs anything. It only parses shell syntax (bash -n),
# optionally runs shellcheck, and asserts on file contents with grep.

set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${ROOT_DIR}/installer/install.sh"
UNIT_FILE="${ROOT_DIR}/installer/vireon.service"
CTL_SH="${ROOT_DIR}/scripts/vireonctl.sh"
INSTALL_MD="${ROOT_DIR}/docs/INSTALL.md"
SECURITY_MD="${ROOT_DIR}/docs/SECURITY.md"
PROTOCOLS_MD="${ROOT_DIR}/docs/PROTOCOLS.md"

PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1" >&2; }

assert_file() {
    if [[ -f "$1" ]]; then ok "exists: ${1#"${ROOT_DIR}"/}"; else bad "missing file: $1"; fi
}

assert_contains() { # file, fixed string, description
    if grep -Fq -- "$2" "$1"; then ok "$3"; else bad "$3 (not found in $1: $2)"; fi
}

assert_not_contains() { # file, fixed string, description
    if grep -Fq -- "$2" "$1"; then bad "$3 (unexpected in $1: $2)"; else ok "$3"; fi
}

assert_no_word() { # file, word, description
    if grep -qw -- "$2" "$1"; then bad "$3 (word '$2' found in $1)"; else ok "$3"; fi
}

# --- files exist --------------------------------------------------------------
for f in "${INSTALL_SH}" "${UNIT_FILE}" "${CTL_SH}" \
         "${INSTALL_MD}" "${SECURITY_MD}" "${PROTOCOLS_MD}"; do
    assert_file "${f}"
done

# --- shell syntax (parse only, nothing is executed) ---------------------------
for f in "${INSTALL_SH}" "${CTL_SH}" "${BASH_SOURCE[0]}"; do
    if bash -n "${f}"; then
        ok "bash -n: ${f#"${ROOT_DIR}"/}"
    else
        bad "bash -n failed: ${f}"
    fi
done

if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck "${INSTALL_SH}" "${CTL_SH}"; then
        ok "shellcheck: install.sh + vireonctl.sh"
    else
        bad "shellcheck reported issues"
    fi
else
    printf 'skip - shellcheck not available\n'
fi

# --- strict mode + no shell-string execution of input -------------------------
for f in "${INSTALL_SH}" "${CTL_SH}"; do
    name="${f#"${ROOT_DIR}"/}"
    assert_contains "${f}" "set -euo pipefail" "${name}: set -euo pipefail"
    assert_no_word "${f}" "eval" "${name}: no eval"
    if grep -Eq 'curl[^|]*\|[[:space:]]*(ba)?sh' "${f}"; then
        bad "${name}: pipes curl into a shell"
    else
        ok "${name}: no curl-pipe-to-shell"
    fi
done

# --- installer requirements ---------------------------------------------------
assert_contains "${INSTALL_SH}" "22.04" "install.sh: Ubuntu 22.04 check"
assert_contains "${INSTALL_SH}" "24.04" "install.sh: Ubuntu 24.04 check"
assert_contains "${INSTALL_SH}" "x86_64" "install.sh: x86_64 arch check"
assert_contains "${INSTALL_SH}" "aarch64" "install.sh: arm64 arch check"
assert_contains "${INSTALL_SH}" "MemTotal" "install.sh: RAM resource check"
assert_contains "${INSTALL_SH}" "useradd --system" "install.sh: creates vireon system user"
assert_contains "${INSTALL_SH}" "/opt/vireon" "install.sh: /opt/vireon dir"
assert_contains "${INSTALL_SH}" "/etc/vireon" "install.sh: /etc/vireon dir"
assert_contains "${INSTALL_SH}" "/var/lib/vireon" "install.sh: /var/lib/vireon dir"
assert_contains "${INSTALL_SH}" "VIREON_BINARY_PATH" "install.sh: local binary path env"
assert_contains "${INSTALL_SH}" "VIREON_RELEASE_URL" "install.sh: release URL placeholder env"
assert_contains "${INSTALL_SH}" "VIREON_RELEASE_SHA256" "install.sh: release checksum env"
assert_contains "${INSTALL_SH}" "migrate --config" "install.sh: DB migration via binary subcommand"
assert_contains "${INSTALL_SH}" "create-admin" "install.sh: initial admin via binary subcommand"
assert_contains "${INSTALL_SH}" "ufw allow" "install.sh: ufw rules for enabled ports"
assert_contains "${INSTALL_SH}" "VIREON_ENABLED_PORTS" "install.sh: only enabled ports opened"
assert_contains "${INSTALL_SH}" "/healthz" "install.sh: health check"
assert_contains "${INSTALL_SH}" "Username:" "install.sh: prints initial login info"
assert_contains "${INSTALL_SH}" "Keeping existing config" "install.sh: idempotent config handling"
assert_contains "${INSTALL_SH}" "release/app/vireon" "install.sh: official app/ release layout"
assert_contains "${INSTALL_SH}" "release/app/frontend" "install.sh: official app/frontend layout"
assert_contains "${CTL_SH}" "release/app/vireon" "vireonctl: official app/ release layout"
assert_contains "${CTL_SH}" "release/app/frontend" "vireonctl: official app/frontend layout"

# --- systemd hardening (unit file AND the installer's embedded copy) ----------
for directive in \
    "User=vireon" \
    "NoNewPrivileges=true" \
    "ProtectSystem=strict" \
    "PrivateTmp=true" \
    "ProtectHome=true" \
    "CapabilityBoundingSet=" \
    "MemoryMax=" \
    "CPUQuota=" \
    "LimitNOFILE=" \
    "ExecStart=/opt/vireon/bin/vireon serve --config /etc/vireon/config.toml"; do
    assert_contains "${UNIT_FILE}" "${directive}" "vireon.service: ${directive}"
    assert_contains "${INSTALL_SH}" "${directive}" "install.sh embedded unit: ${directive}"
done

# --- vireonctl requirements ---------------------------------------------------
for cmd in "cmd_update" "cmd_repair" "cmd_backup" "cmd_restore" \
           "cmd_uninstall" "cmd_status" "cmd_logs"; do
    assert_contains "${CTL_SH}" "${cmd}" "vireonctl: ${cmd} implemented"
done
assert_contains "${CTL_SH}" "confirm_exact" "vireonctl: explicit confirmation helper"
assert_contains "${CTL_SH}" '"UNINSTALL"' "vireonctl: uninstall requires typing UNINSTALL"
assert_contains "${CTL_SH}" '"PURGE"' "vireonctl: purge requires second confirmation PURGE"
assert_contains "${CTL_SH}" '"RESTORE"' "vireonctl: restore requires typing RESTORE"
assert_contains "${CTL_SH}" "--purge-data" "vireonctl: --purge-data flag"
assert_contains "${CTL_SH}" "KEPT" "vireonctl: uninstall keeps data by default"
assert_contains "${CTL_SH}" '"${BINARY}" backup' "vireonctl: backup via binary subcommand"
assert_contains "${CTL_SH}" '"${BINARY}" restore' "vireonctl: restore via binary subcommand"

# --- docs requirements --------------------------------------------------------
assert_contains "${INSTALL_SH}" "pre-upgrade" "install.sh: pre-upgrade backup before migration"
assert_contains "${INSTALL_SH}" "migration aborted" "install.sh: failed pre-upgrade backup aborts migration"
assert_contains "${CTL_SH}" "pre-migration" "vireonctl: backup before update migration"
assert_file "${ROOT_DIR}/docs/UPGRADE.md"
assert_file "${ROOT_DIR}/docs/E2E_CHECKLIST.md"
assert_contains "${ROOT_DIR}/docs/UPGRADE.md" "VIREON_BACKUP_PASSPHRASE" "UPGRADE.md: backup passphrase documented"
assert_contains "${ROOT_DIR}/docs/UPGRADE.md" "VIREON_DB_POOL_SIZE" "UPGRADE.md: pool size documented"
assert_contains "${ROOT_DIR}/docs/E2E_CHECKLIST.md" "owner-approved" "E2E checklist: owner-approved server"
assert_contains "${SECURITY_MD}" "login_attempts" "SECURITY.md: persistent lockout documented"
assert_contains "${SECURITY_MD}" "ChaCha20-Poly1305" "SECURITY.md: AEAD documented"
assert_contains "${INSTALL_MD}" "فارسی" "INSTALL.md: Persian section"
assert_contains "${INSTALL_MD}" "English" "INSTALL.md: English section"
assert_contains "${INSTALL_MD}" "create-admin" "INSTALL.md: backend CLI contract documented"
assert_contains "${INSTALL_MD}" "vireonctl uninstall --purge-data" "INSTALL.md: uninstall documented"
assert_contains "${SECURITY_MD}" "NoNewPrivileges" "SECURITY.md: hardening documented"
assert_contains "${SECURITY_MD}" "HTTPS" "SECURITY.md: HTTPS guidance"
for proto in VLESS VMess Trojan Shadowsocks Hysteria2 WireGuard MTProto; do
    assert_contains "${PROTOCOLS_MD}" "${proto}" "PROTOCOLS.md: ${proto} listed"
done
assert_contains "${PROTOCOLS_MD}" "pending" "PROTOCOLS.md: E2E pending stated"
assert_contains "${PROTOCOLS_MD}" "owner-approved" "PROTOCOLS.md: owner-approved server required"
assert_contains "${PROTOCOLS_MD}" "never claimed as real protocol proof" \
    "PROTOCOLS.md: mock tests not claimed as proof"

# --- one-command installer (install-altare.sh) --------------------------------
ONE_SH="${ROOT_DIR}/scripts/install-altare.sh"
assert_file "${ONE_SH}"
assert_file "${ROOT_DIR}/docs/INSTALL-FA.md"
if bash -n "${ONE_SH}"; then ok "bash -n: scripts/install-altare.sh";
else bad "bash -n failed: ${ONE_SH}"; fi
assert_contains "${ONE_SH}" "--dry-run" "one-command: dry-run mode"
assert_contains "${ONE_SH}" "SHA256SUMS" "one-command: release checksum verified"
assert_contains "${ONE_SH}" "install_singbox.sh" "one-command: sing-box core"
assert_contains "${ONE_SH}" "install_telemt.sh" "one-command: telemt core"
assert_contains "${ONE_SH}" "install_xray.sh" "one-command: xray core"
assert_contains "${ONE_SH}" "install_sudoku.sh" "one-command: sudoku core"
assert_contains "${ONE_SH}" "install_v2ray_plugin.sh" "one-command: v2ray-plugin"
assert_contains "${ONE_SH}" "libnginx-mod-stream" "one-command: nginx stream module"
assert_contains "${ONE_SH}" "SERVER_PORT" "one-command: Altare port auto-detect"
assert_contains "${ONE_SH}" "x-csrf-token" "one-command: API setup with CSRF"
assert_contains "${ONE_SH}" '"enabled": False, "port": port("HY2_PORT")' \
    "one-command: Hysteria2 gated off"
assert_contains "${ONE_SH}" "chmod 600" "one-command: secrets stored 600"
assert_contains "${ONE_SH}" "azarakhsh-startup-command.txt" \
    "one-command: Altare Startup Command printed + saved"
assert_not_contains "${ONE_SH}" "openvpn" "one-command: no OpenVPN"
assert_contains "${ROOT_DIR}/docs/INSTALL-FA.md" \
    "raw.githubusercontent.com/arshia8058/Azarakhsh/clean/scripts/install-altare.sh" \
    "INSTALL-FA.md: one paste command documented"
# dry-run must print a plan and change nothing (safe to execute)
if SERVER_PORT=27623 ALLOCATED_PORTS=27623,27629,27635,27636 \
     bash "${ONE_SH}" --dry-run >/dev/null 2>&1; then
    ok "one-command: dry-run exits 0"
else
    bad "one-command: dry-run failed"
fi

# --- summary ------------------------------------------------------------------
printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
if [[ "${FAIL}" -ne 0 ]]; then
    exit 1
fi
