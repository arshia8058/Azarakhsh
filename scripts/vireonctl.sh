#!/usr/bin/env bash
# vireonctl — management CLI for an installed AZARAKHSH panel.
#
# Usage:
#   vireonctl status
#   vireonctl logs [-n LINES] [-f]
#   vireonctl backup [OUTPUT_FILE]
#   vireonctl restore BACKUP_FILE
#   vireonctl update
#   vireonctl repair
#   vireonctl uninstall [--purge-data]
#
# Update inputs (environment variables, same contract as the installer):
#   VIREON_BINARY_PATH     Local pre-built binary to install.
#   VIREON_FRONTEND_DIR    Local built frontend assets (optional).
#   VIREON_RELEASE_URL     HTTPS URL of a release tarball (placeholder until
#                          official releases exist; no default URL).
#   VIREON_RELEASE_SHA256  Expected SHA-256; required with a release URL
#                          unless VIREON_ALLOW_UNVERIFIED_RELEASE=1.
#
# Expected backend binary CLI (see docs/INSTALL.md):
#   vireon serve|migrate --config /etc/vireon/config.toml
#   vireon backup  --config /etc/vireon/config.toml --output FILE
#   vireon restore --config /etc/vireon/config.toml --input FILE
#   vireon --version
# Health endpoint: GET http://127.0.0.1:<panel-port>/healthz -> HTTP 200.
#
# Destructive actions need explicit typed confirmation:
#   restore   -> type RESTORE
#   uninstall -> type UNINSTALL (keeps /etc/vireon and /var/lib/vireon)
#   uninstall --purge-data -> type UNINSTALL, then type PURGE as a second
#                             confirmation before data/backups are deleted.
# Non-interactive equivalents (for automation the operator controls):
#   VIREON_CONFIRM_RESTORE=RESTORE
#   VIREON_CONFIRM_UNINSTALL=UNINSTALL
#   VIREON_CONFIRM_PURGE=PURGE   (in addition to the uninstall confirmation)

set -euo pipefail

readonly VIREON_USER="vireon"
readonly VIREON_GROUP="vireon"
readonly INSTALL_DIR="/opt/vireon"
readonly BIN_DIR="/opt/vireon/bin"
readonly BINARY="/opt/vireon/bin/vireon"
readonly FRONTEND_DEST="/opt/vireon/frontend"
readonly CONFIG_DIR="/etc/vireon"
readonly CONFIG_FILE="/etc/vireon/config.toml"
readonly ENV_FILE="/etc/vireon/vireon.env"
readonly DATA_DIR="/var/lib/vireon"
readonly BACKUP_DIR="/var/lib/vireon/backups"
readonly LOG_DIR="/var/log/vireon"
readonly UNIT_PATH="/etc/systemd/system/vireon.service"
readonly SERVICE="vireon.service"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TMP_WORK=""

log()  { printf '[vireonctl] %s\n' "$*"; }
warn() { printf '[vireonctl] WARNING: %s\n' "$*" >&2; }
die()  { printf '[vireonctl] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [[ -n "${TMP_WORK}" && -d "${TMP_WORK}" ]]; then
        rm -rf -- "${TMP_WORK}"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: vireonctl <command> [options]

  status                 Service state, version and health check
  logs [-n LINES] [-f]   Show service logs (journalctl)
  backup [OUTPUT_FILE]   Create a validated backup (default: timestamped
                         file in /var/lib/vireon/backups)
  restore BACKUP_FILE    Restore a backup (asks to type RESTORE;
                         a safety backup is taken first)
  update                 Update binary/frontend from VIREON_BINARY_PATH or
                         VIREON_RELEASE_URL (backup first, rollback on failure)
  repair                 Fix user/dirs/permissions/unit, restart, health check
  uninstall              Remove panel, keep config/data/backups
                         (asks to type UNINSTALL)
  uninstall --purge-data Also delete config/data/backups and the vireon user
                         (second confirmation: type PURGE)
  help                   This text
EOF
}

require_root() {
    [[ "${EUID}" -eq 0 ]] || die "This command needs root (sudo vireonctl $1)."
}

panel_port() {
    local port=""
    if [[ -r "${ENV_FILE}" ]]; then
        port="$(awk -F= '$1 == "VIREON_PANEL_PORT" {print $2}' "${ENV_FILE}" | tail -n 1)"
    fi
    if [[ "${port}" =~ ^[0-9]+$ ]]; then
        printf '%s' "${port}"
    else
        printf '8080'
    fi
}

health_check() {
    local port url attempt
    port="$(panel_port)"
    url="http://127.0.0.1:${port}/healthz"
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if curl --fail --silent --max-time 3 "${url}" >/dev/null 2>&1; then
            log "Health check passed (${url})."
            return 0
        fi
        sleep 2
    done
    warn "Health check failed: ${url}"
    return 1
}

# Ask for an exact typed word, unless the matching env confirmation is set.
# $1 = env var name, $2 = expected word, $3 = prompt text
confirm_exact() {
    local env_name="$1" expected="$2" prompt="$3" answer=""
    if [[ "${!env_name:-}" == "${expected}" ]]; then
        log "Confirmation accepted via ${env_name}."
        return 0
    fi
    if [[ ! -t 0 ]]; then
        die "Refusing without confirmation. Re-run interactively and type ${expected}, or set ${env_name}=${expected}."
    fi
    printf '%s\nType %s to continue: ' "${prompt}" "${expected}"
    IFS= read -r answer
    [[ "${answer}" == "${expected}" ]] || die "Confirmation did not match '${expected}'. Aborted, nothing changed."
}

cmd_status() {
    if [[ -x "${BINARY}" ]]; then
        printf 'Version: '
        "${BINARY}" --version 2>/dev/null || printf '(unknown)\n'
    else
        printf 'Version: binary not found at %s\n' "${BINARY}"
    fi
    systemctl --no-pager --full status "${SERVICE}" || true
    if curl --fail --silent --max-time 3 \
            "http://127.0.0.1:$(panel_port)/healthz" >/dev/null 2>&1; then
        log "Health: OK"
    else
        warn "Health: NOT responding on port $(panel_port)"
    fi
}

cmd_logs() {
    local lines="100" follow="no"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -n)
                [[ $# -ge 2 ]] || die "logs -n needs a line count."
                lines="$2"
                shift 2
                ;;
            -f|--follow)
                follow="yes"
                shift
                ;;
            *)
                die "Unknown logs option: $1"
                ;;
        esac
    done
    [[ "${lines}" =~ ^[0-9]+$ ]] || die "Invalid line count: ${lines}"
    if [[ "${follow}" == "yes" ]]; then
        journalctl -u "${SERVICE}" -n "${lines}" -f
    else
        journalctl -u "${SERVICE}" -n "${lines}" --no-pager
    fi
}

# Creates a backup; prints the resulting path on stdout (logs go to stderr
# via log() redirection by callers that capture stdout).
do_backup() {
    local output="${1:-}"
    if [[ -z "${output}" ]]; then
        mkdir -p "${BACKUP_DIR}"
        output="${BACKUP_DIR}/azarakhsh-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
    fi
    [[ -x "${BINARY}" ]] || die "Binary not found: ${BINARY}. Is AZARAKHSH installed?"
    log "Creating backup: ${output}"
    runuser -u "${VIREON_USER}" -- "${BINARY}" backup \
        --config "${CONFIG_FILE}" --output "${output}"
    [[ -s "${output}" ]] || die "Backup command finished but ${output} is missing/empty."
    chmod 0600 "${output}" 2>/dev/null || true
    log "Backup created: ${output}"
    printf '%s\n' "${output}"
}

cmd_backup() {
    require_root "backup"
    [[ $# -le 1 ]] || die "Usage: vireonctl backup [OUTPUT_FILE]"
    do_backup "${1:-}" >/dev/null
}

cmd_restore() {
    require_root "restore"
    [[ $# -eq 1 ]] || die "Usage: vireonctl restore BACKUP_FILE"
    local input="$1"
    [[ -f "${input}" ]] || die "Backup file not found: ${input}"
    [[ -x "${BINARY}" ]] || die "Binary not found: ${BINARY}. Is AZARAKHSH installed?"

    confirm_exact "VIREON_CONFIRM_RESTORE" "RESTORE" \
        "This replaces the current AZARAKHSH database/config with ${input}."

    log "Taking a safety backup of the current state first..."
    do_backup >/dev/null

    log "Stopping service..."
    systemctl stop "${SERVICE}" || true
    log "Restoring from ${input} (binary validates the backup before applying)..."
    if ! runuser -u "${VIREON_USER}" -- "${BINARY}" restore \
            --config "${CONFIG_FILE}" --input "${input}"; then
        warn "Restore failed. Restarting the service with the previous data."
        systemctl start "${SERVICE}" || true
        die "Restore failed; previous data left in place. Safety backup is in ${BACKUP_DIR}."
    fi
    runuser -u "${VIREON_USER}" -- "${BINARY}" migrate --config "${CONFIG_FILE}"
    systemctl start "${SERVICE}"
    health_check || die "Restored, but the panel is not healthy. See: vireonctl logs"
    log "Restore complete."
}

# Resolve update sources into TMP_WORK. Sets SRC_BINARY / SRC_FRONTEND.
SRC_BINARY=""
SRC_FRONTEND=""

resolve_update_sources() {
    TMP_WORK="$(mktemp -d)"
    if [[ -n "${VIREON_RELEASE_URL:-}" ]]; then
        [[ "${VIREON_RELEASE_URL}" == https://* ]] \
            || die "VIREON_RELEASE_URL must be an https:// URL."
        local tarball="${TMP_WORK}/release.tar.gz"
        log "Downloading release tarball..."
        curl --fail --location --proto '=https' --tlsv1.2 \
            --output "${tarball}" "${VIREON_RELEASE_URL}"
        if [[ -n "${VIREON_RELEASE_SHA256:-}" ]]; then
            [[ "${VIREON_RELEASE_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]] \
                || die "VIREON_RELEASE_SHA256 must be 64 hex characters."
            printf '%s  %s\n' "${VIREON_RELEASE_SHA256}" "${tarball}" \
                | sha256sum --check --quiet - \
                || die "Release checksum mismatch. Aborting update."
            log "Release checksum verified."
        elif [[ "${VIREON_ALLOW_UNVERIFIED_RELEASE:-0}" == "1" ]]; then
            warn "Updating from an UNVERIFIED release (VIREON_ALLOW_UNVERIFIED_RELEASE=1)."
        else
            die "Set VIREON_RELEASE_SHA256, or explicitly set VIREON_ALLOW_UNVERIFIED_RELEASE=1."
        fi
        mkdir -p "${TMP_WORK}/release"
        tar -xzf "${tarball}" -C "${TMP_WORK}/release"
        # Official release tarballs use app/vireon + app/frontend (the same
        # layout the in-panel updater expects); accept the older flat layouts too.
        if [[ -f "${TMP_WORK}/release/app/vireon" ]]; then
            SRC_BINARY="${TMP_WORK}/release/app/vireon"
        elif [[ -f "${TMP_WORK}/release/vireon" ]]; then
            SRC_BINARY="${TMP_WORK}/release/vireon"
        elif [[ -f "${TMP_WORK}/release/bin/vireon" ]]; then
            SRC_BINARY="${TMP_WORK}/release/bin/vireon"
        else
            die "Release tarball does not contain a 'vireon' binary."
        fi
        if [[ -d "${TMP_WORK}/release/app/frontend" ]]; then
            SRC_FRONTEND="${TMP_WORK}/release/app/frontend"
        elif [[ -d "${TMP_WORK}/release/frontend" ]]; then
            SRC_FRONTEND="${TMP_WORK}/release/frontend"
        fi
    elif [[ -n "${VIREON_BINARY_PATH:-}" ]]; then
        [[ -f "${VIREON_BINARY_PATH}" ]] || die "VIREON_BINARY_PATH not found: ${VIREON_BINARY_PATH}"
        SRC_BINARY="${VIREON_BINARY_PATH}"
    else
        die "Nothing to update from. Set VIREON_BINARY_PATH or VIREON_RELEASE_URL (see docs/INSTALL.md)."
    fi

    if [[ -n "${VIREON_FRONTEND_DIR:-}" && "${VIREON_FRONTEND_DIR}" != "none" ]]; then
        [[ -d "${VIREON_FRONTEND_DIR}" ]] || die "VIREON_FRONTEND_DIR not found: ${VIREON_FRONTEND_DIR}"
        SRC_FRONTEND="${VIREON_FRONTEND_DIR}"
    fi
}

cmd_update() {
    require_root "update"
    [[ -x "${BINARY}" ]] || die "Binary not found: ${BINARY}. Run the installer first."
    resolve_update_sources

    # Upgrade path: full backup BEFORE the new binary migrates the DB.
    # The binary additionally snapshots <db>.pre-upgrade-*.bak when
    # migrations are pending, and a failed migration rolls back below.
    log "Backing up before update (pre-migration)..."
    do_backup >/dev/null

    cp -a -- "${BINARY}" "${BINARY}.prev"
    log "Previous binary kept at ${BINARY}.prev."

    systemctl stop "${SERVICE}" || true
    install -o root -g "${VIREON_GROUP}" -m 0755 -- "${SRC_BINARY}" "${BINARY}.new"
    mv -f -- "${BINARY}.new" "${BINARY}"

    if [[ -n "${SRC_FRONTEND}" ]]; then
        rm -rf -- "${FRONTEND_DEST}.new" "${FRONTEND_DEST}.old"
        mkdir -p "${FRONTEND_DEST}.new"
        cp -a -- "${SRC_FRONTEND}/." "${FRONTEND_DEST}.new/"
        if [[ -d "${FRONTEND_DEST}" ]]; then
            mv -- "${FRONTEND_DEST}" "${FRONTEND_DEST}.old"
        fi
        mv -- "${FRONTEND_DEST}.new" "${FRONTEND_DEST}"
        rm -rf -- "${FRONTEND_DEST}.old"
        chown -R root:"${VIREON_GROUP}" "${FRONTEND_DEST}"
        chmod -R a+rX "${FRONTEND_DEST}"
        log "Frontend assets updated."
    fi

    if ! runuser -u "${VIREON_USER}" -- "${BINARY}" migrate --config "${CONFIG_FILE}"; then
        warn "Migration failed with the new binary. Rolling back to the previous binary."
        mv -f -- "${BINARY}.prev" "${BINARY}"
        systemctl start "${SERVICE}" || true
        die "Update rolled back. The pre-update backup is in ${BACKUP_DIR}."
    fi

    systemctl start "${SERVICE}"
    if ! health_check; then
        warn "New version is not healthy. Rolling back to the previous binary."
        systemctl stop "${SERVICE}" || true
        mv -f -- "${BINARY}.prev" "${BINARY}"
        systemctl start "${SERVICE}" || true
        die "Update rolled back. See: vireonctl logs"
    fi
    printf 'Updated to: '
    "${BINARY}" --version 2>/dev/null || printf '(unknown version)\n'
    log "Update complete."
}

cmd_repair() {
    require_root "repair"
    log "Repairing user, directories and permissions (data is not touched)..."

    if ! getent group "${VIREON_GROUP}" >/dev/null; then
        groupadd --system "${VIREON_GROUP}"
        log "Recreated system group '${VIREON_GROUP}'."
    fi
    if ! id -u "${VIREON_USER}" >/dev/null 2>&1; then
        useradd --system --gid "${VIREON_GROUP}" \
            --home-dir "${DATA_DIR}" --no-create-home \
            --shell /usr/sbin/nologin "${VIREON_USER}"
        log "Recreated system user '${VIREON_USER}'."
    fi

    install -d -o root -g "${VIREON_GROUP}" -m 0755 "${INSTALL_DIR}" "${BIN_DIR}" "${FRONTEND_DEST}"
    install -d -o root -g "${VIREON_GROUP}" -m 0750 "${CONFIG_DIR}"
    install -d -o "${VIREON_USER}" -g "${VIREON_GROUP}" -m 0750 \
        "${DATA_DIR}" "${BACKUP_DIR}" "${LOG_DIR}"

    if [[ -f "${CONFIG_FILE}" ]]; then
        chown root:"${VIREON_GROUP}" "${CONFIG_FILE}"
        chmod 0640 "${CONFIG_FILE}"
    else
        warn "Config missing: ${CONFIG_FILE}. Re-run installer/install.sh to recreate it."
    fi
    if [[ -f "${ENV_FILE}" ]]; then
        chown root:"${VIREON_GROUP}" "${ENV_FILE}"
        chmod 0640 "${ENV_FILE}"
    fi
    if [[ -f "${BINARY}" ]]; then
        chown root:"${VIREON_GROUP}" "${BINARY}"
        chmod 0755 "${BINARY}"
    else
        warn "Binary missing: ${BINARY}. Re-run installer/install.sh or vireonctl update."
    fi
    chown -R "${VIREON_USER}":"${VIREON_GROUP}" "${DATA_DIR}" "${LOG_DIR}"

    if [[ ! -f "${UNIT_PATH}" ]]; then
        local candidate=""
        for candidate in \
            "${SCRIPT_DIR}/../installer/vireon.service" \
            "${SCRIPT_DIR}/vireon.service"; do
            if [[ -f "${candidate}" ]]; then
                install -o root -g root -m 0644 -- "${candidate}" "${UNIT_PATH}"
                log "Restored systemd unit from ${candidate}."
                break
            fi
        done
        [[ -f "${UNIT_PATH}" ]] \
            || die "Systemd unit missing and no vireon.service found nearby. Re-run installer/install.sh."
    fi

    systemctl daemon-reload
    systemctl enable "${SERVICE}" >/dev/null
    if [[ -x "${BINARY}" && -f "${CONFIG_FILE}" ]]; then
        runuser -u "${VIREON_USER}" -- "${BINARY}" migrate --config "${CONFIG_FILE}"
    fi
    systemctl restart "${SERVICE}"
    health_check || die "Repair finished but the panel is not healthy. See: vireonctl logs"
    log "Repair complete."
}

cmd_uninstall() {
    require_root "uninstall"
    local purge="no"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --purge-data) purge="yes"; shift ;;
            *) die "Unknown uninstall option: $1" ;;
        esac
    done

    if [[ "${purge}" == "yes" ]]; then
        confirm_exact "VIREON_CONFIRM_UNINSTALL" "UNINSTALL" \
            "This uninstalls AZARAKHSH AND, after a second confirmation, deletes all data and backups."
        confirm_exact "VIREON_CONFIRM_PURGE" "PURGE" \
            "Second confirmation: ${CONFIG_DIR}, ${DATA_DIR} (including backups) will be permanently deleted."
    else
        confirm_exact "VIREON_CONFIRM_UNINSTALL" "UNINSTALL" \
            "This uninstalls the AZARAKHSH panel. Config, data and backups in ${CONFIG_DIR} and ${DATA_DIR} are KEPT."
    fi

    log "Stopping and disabling service..."
    systemctl stop "${SERVICE}" 2>/dev/null || true
    systemctl disable "${SERVICE}" 2>/dev/null || true
    rm -f -- "${UNIT_PATH}"
    systemctl daemon-reload || true

    rm -rf -- "${INSTALL_DIR}"
    rm -f -- /usr/local/bin/vireonctl
    log "Removed ${INSTALL_DIR}, the systemd unit and vireonctl."

    if [[ "${purge}" == "yes" ]]; then
        rm -rf -- "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"
        if id -u "${VIREON_USER}" >/dev/null 2>&1; then
            userdel "${VIREON_USER}" 2>/dev/null || warn "Could not delete user '${VIREON_USER}'."
        fi
        if getent group "${VIREON_GROUP}" >/dev/null; then
            groupdel "${VIREON_GROUP}" 2>/dev/null || warn "Could not delete group '${VIREON_GROUP}'."
        fi
        log "Purged config, data, backups and the vireon user/group."
    else
        log "Kept (delete manually if you really want): ${CONFIG_DIR} ${DATA_DIR} ${LOG_DIR}"
        log "Reinstalling later will reuse the kept data and admin account."
    fi
    log "Note: ufw rules, if any were added, were left in place. Review with: ufw status"
    log "Uninstall complete."
}

main() {
    local command="${1:-help}"
    if [[ $# -gt 0 ]]; then
        shift
    fi
    case "${command}" in
        status)    cmd_status "$@" ;;
        logs)      cmd_logs "$@" ;;
        backup)    cmd_backup "$@" ;;
        restore)   cmd_restore "$@" ;;
        update)    cmd_update "$@" ;;
        repair)    cmd_repair "$@" ;;
        uninstall) cmd_uninstall "$@" ;;
        help|-h|--help) usage ;;
        *)
            usage >&2
            die "Unknown command: ${command}"
            ;;
    esac
}

main "$@"
