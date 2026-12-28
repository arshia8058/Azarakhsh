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
assert_contains "${ONE_SH}" '"enabled": True, "port": port("HY2_PORT")' \
    "one-command: Hysteria2 core enabled, links gated by verified"
assert_contains "${ONE_SH}" 'inb.get("items"' \
    "one-command: inbounds list items shape (no duplicate reruns)"
assert_contains "${ONE_SH}" 'users.get("items"' \
    "one-command: users list items shape"
assert_contains "${ONE_SH}" '"entry_public_ip"' \
    "one-command: direct host IP from SERVER_IP"
assert_contains "${ONE_SH}" '"protocols": ALL_PROTOS' \
    "one-command: first user gets sudoku+hysteria2 too"
assert_contains "${ONE_SH}" "sync_ss_ws.py --launch" \
    "one-command: SS-WS v2ray-plugin bridges launched"
assert_contains "${ONE_SH}" "disable seeded" \
    "one-command: seeded duplicate direct inbounds disabled"
assert_contains "${ONE_SH}" "chmod 600" "one-command: secrets stored 600"
assert_contains "${ONE_SH}" "azarakhsh-startup-command.txt" \
    "one-command: Altare Startup Command printed + saved"
assert_not_contains "${ONE_SH}" "openvpn" "one-command: no OpenVPN"
# Generated launchers: '[ -f x ] && nohup ... &' backgrounds the whole
# AND-list subshell, which holds the sync capture pipes -> 25s timeout
# -> rollback, core down. Must be if-blocks with stdin </dev/null.
assert_not_contains "${ONE_SH}" "&& nohup" \
    "one-command: no '[ -f x ] && nohup' launcher form"
assert_not_contains "${ONE_SH}" "|| nohup" \
    "one-command: no '|| nohup' launcher form"
if grep -E 'nohup' "${ONE_SH}" | grep -vq '</dev/null'; then
    bad "one-command: every generated nohup redirects stdin </dev/null"
else
    ok "one-command: every generated nohup redirects stdin </dev/null"
fi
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

# --- split domains / front block / cloudflared / supervision / rerun ----------
for flag in "--panel-domain" "--front-domain" "--direct-host" \
            "--front-port" "--cloudflared-token-file"; do
    assert_contains "${ONE_SH}" "${flag}" "one-command: ${flag} option"
done
assert_contains "${ONE_SH}" "listen 127.0.0.1:18081;" \
    "one-command: dedicated nginx front block on 127.0.0.1:18081"
assert_contains "${ONE_SH}" "return 404;" \
    "one-command: front block 404 fallback (no panel)"
assert_contains "${ONE_SH}" 'server_name ${FRONT_DOMAIN:-_};' \
    "one-command: front block server_name is the front domain"
assert_contains "${ONE_SH}" 'server_name ${PANEL_DOMAIN:-_};' \
    "one-command: panel block server_name is the panel domain"
assert_contains "${ONE_SH}" "http://127.0.0.1:18081" \
    "one-command: cloudflared ingress guidance to front block"
assert_contains "${ONE_SH}" "CLOUDFLARED.md" \
    "one-command: cloudflared guidance file generated"
assert_contains "${ONE_SH}" 'tunnel --no-autoupdate --protocol http2 run' \
    "one-command: cloudflared started from token file (env, not argv)"
assert_contains "${ONE_SH}" "run-cloudflared.sh" \
    "one-command: cloudflared launcher generated"
assert_contains "${ONE_SH}" "supervise_cores" \
    "one-command: watcher supervision for dead cores"
assert_contains "${ONE_SH}" "dead core(s)" \
    "one-command: supervision logs dead cores"
assert_contains "${ONE_SH}" "LAST_SUPERVISE_RESTART" \
    "one-command: supervision restart cooldown"
assert_contains "${ONE_SH}" "preserved_env_value" \
    "one-command: existing env.sh preserved on re-run"
assert_contains "${ONE_SH}" "preserving existing settings/protocols (bare re-run)" \
    "one-command: bare re-run preserves panel settings/protocols"
assert_contains "${ONE_SH}" "preserving existing config.toml" \
    "one-command: bare re-run preserves config.toml"
assert_contains "${ONE_SH}" "CUSTOM_ENV" \
    "one-command: operator env.sh exports preserved"
assert_contains "${ONE_SH}" "is a proxied go.altare domain" \
    "one-command: proxied direct host / SERVER_IP asserted"
assert_contains "${ONE_SH}" '"entry_domain": front_host' \
    "one-command: entry_domain setting is the front domain"
assert_contains "${ONE_SH}" '"host": panel_host' \
    "one-command: host setting is the panel domain"
assert_not_contains "${ONE_SH}" "HOST_FOR_LINKS" \
    "one-command: single conflated host variable removed"

# dry-run: split domains show panel/front/direct + front block
TMP_DRY="$(mktemp -d)"
split_out="$(env -i PATH="${PATH}" HOME="${HOME}" SERVER_PORT=27623 \
    SERVER_IP=203.0.113.10 bash "${ONE_SH}" --dry-run \
    --install-dir "${TMP_DRY}/fresh" \
    --panel-domain panel.example.org \
    --front-domain front.example.org \
    --direct-host 203.0.113.10 \
    --ports 27623,27629,27635,27636 2>&1)"
for needle in "panel.example.org" "front.example.org" "203.0.113.10" \
              "127.0.0.1:18081" "http://127.0.0.1:18081"; do
    if grep -Fq -- "${needle}" <<<"${split_out}"; then
        ok "one-command dry-run split: ${needle}"
    else
        bad "one-command dry-run split missing: ${needle}"
    fi
done
# dry-run: backcompat --domain sets panel+front
backcompat_out="$(env -i PATH="${PATH}" HOME="${HOME}" SERVER_PORT=27623 \
    bash "${ONE_SH}" --dry-run --install-dir "${TMP_DRY}/fresh2" \
    --domain panel.example.go.altare.global \
    --ports 27623,27629,27635,27636 2>&1)"
if grep -Fq "panel domain : panel.example.go.altare.global" <<<"${backcompat_out}" \
   && grep -Fq "front domain: panel.example.go.altare.global" <<<"${backcompat_out}"; then
    ok "one-command dry-run: --domain backcompat panel+front"
else
    bad "one-command dry-run: --domain backcompat panel+front"
fi
# dry-run: proxied direct host and proxied SERVER_IP are rejected
if env -i PATH="${PATH}" HOME="${HOME}" bash "${ONE_SH}" --dry-run \
     --install-dir "${TMP_DRY}/fresh3" \
     --direct-host x.go.altare.global >/dev/null 2>&1; then
    bad "one-command dry-run: proxied --direct-host accepted"
else
    ok "one-command dry-run: proxied --direct-host rejected"
fi
if env -i PATH="${PATH}" HOME="${HOME}" SERVER_IP=x.go.altare.global \
     bash "${ONE_SH}" --dry-run \
     --install-dir "${TMP_DRY}/fresh4" >/dev/null 2>&1; then
    bad "one-command dry-run: proxied SERVER_IP accepted"
else
    ok "one-command dry-run: proxied SERVER_IP rejected"
fi
# dry-run: bare re-run preserves existing env.sh domains/ports/admin
mkdir -p "${TMP_DRY}/existing"
cat > "${TMP_DRY}/existing/env.sh" <<'ENVEOF'
export VIREON_PANEL_URL=http://127.0.0.1:18099
export VIREON_PANEL_USERNAME=preservedadmin
export VIREON_PANEL_DOMAIN=panel.preserved.example.org
export VIREON_FRONT_DOMAIN=front.preserved.example.org
export VIREON_FRONT_PORT=8443
export VIREON_DIRECT_HOST=198.51.100.7
export VIREON_ALLOCATED_PORTS=31001,31002,31003,31004
ENVEOF
preserved_out="$(env -i PATH="${PATH}" HOME="${HOME}" SERVER_PORT=31001 \
    SERVER_IP=198.51.100.7 bash "${ONE_SH}" --dry-run \
    --install-dir "${TMP_DRY}/existing" 2>&1)"
for needle in "panel.preserved.example.org" "front.preserved.example.org" \
              "198.51.100.7" "31001 31002 31003 31004" \
              "127.0.0.1:18099" "preservedadmin" "8443"; do
    if grep -Fq -- "${needle}" <<<"${preserved_out}"; then
        ok "one-command dry-run preserved env: ${needle}"
    else
        bad "one-command dry-run preserved env missing: ${needle}"
    fi
done
# explicit flag overrides preserved front, panel stays preserved
override_out="$(env -i PATH="${PATH}" HOME="${HOME}" SERVER_PORT=31001 \
    SERVER_IP=198.51.100.7 bash "${ONE_SH}" --dry-run \
    --install-dir "${TMP_DRY}/existing" \
    --front-domain newfront.example.org 2>&1)"
if grep -Fq "front domain: newfront.example.org" <<<"${override_out}" \
   && grep -Fq "panel domain : panel.preserved.example.org" <<<"${override_out}"; then
    ok "one-command dry-run: explicit front overrides, panel preserved"
else
    bad "one-command dry-run: explicit front overrides, panel preserved"
fi
rm -rf "${TMP_DRY}"
# duplicate + overflow ports rejected
if bash "${ONE_SH}" --dry-run --ports 443,443 2>/dev/null; then bad "duplicate ports rejected"; else ok "duplicate ports rejected"; fi
if bash "${ONE_SH}" --dry-run --front-port 99999999999999999999999 2>/dev/null; then bad "overflow port rejected"; else ok "overflow port rejected"; fi
for needle in 'cores-FAILED' 'duplicate allocated ports' 'entry_public_ip"] = direct_ip'; do
  if grep -Fq -- "$needle" "${ONE_SH}"; then ok "installer guard: $needle"; else bad "installer guard missing: $needle"; fi
done

# --- summary ------------------------------------------------------------------
printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
if [[ "${FAIL}" -ne 0 ]]; then
    exit 1
fi
