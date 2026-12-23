#!/usr/bin/env bash
# AZARAKHSH panel installer — Ubuntu 22.04 / 24.04, x86_64 or arm64.
#
# Idempotent: re-running upgrades the binary/frontend in place and keeps the
# existing config, database, secret key and admin account untouched.
#
# Inputs (environment variables only; nothing is read interactively):
#   VIREON_BINARY_PATH      Local pre-built `vireon` binary to install.
#                           Default search: <repo>/backend/target/release/vireon,
#                           ./vireon next to this script.
#   VIREON_FRONTEND_DIR     Local built frontend assets (Vite dist output).
#                           Default search: <repo>/frontend/dist, ./frontend-dist,
#                           ./dist next to this script. Optional if the binary
#                           embeds its assets (set VIREON_FRONTEND_DIR=none).
#   VIREON_RELEASE_URL      HTTPS URL of a release tarball containing
#                           `app/vireon` + `app/frontend/` (official layout;
#                           flat `vireon` + `frontend/` also accepted).
#   VIREON_RELEASE_SHA256   Expected SHA-256 of the release tarball. Required
#                           with VIREON_RELEASE_URL unless
#                           VIREON_ALLOW_UNVERIFIED_RELEASE=1 is set explicitly.
#   VIREON_PANEL_PORT       Panel TCP port (default 8080).
#   VIREON_PANEL_BIND       Panel bind address (default 0.0.0.0).
#   VIREON_DOMAIN           Public hostname, only used to print the login URL.
#   VIREON_ADMIN_USERNAME   Initial admin username (default: admin).
#   VIREON_ADMIN_PASSWORD   Initial admin password. If unset, a random one is
#                           generated and printed once. Only used when the
#                           admin account does not exist yet.
#   VIREON_ENABLED_PORTS    Extra firewall ports to open, space separated,
#                           e.g. "443/tcp 8443/udp". Only these plus the panel
#                           port are opened, and only if ufw is already active.
#   VIREON_MODE             Entry mode: legacy (default) | ip | domain.
#                           ip = single public IPv4 + one entry port, no
#                           domain/DNS/Cloudflare (plain-HTTP entry).
#   VIREON_PUBLIC_IP        Public IPv4 (required for ip mode).
#   VIREON_ENTRY_PORT       Main entry TCP port (default 443; not 22/panel).
#   VIREON_FRONT_DOMAIN     Front domain (domain mode).
#   VIREON_ALLOW_UNSUPPORTED_OS=1   Bypass the Ubuntu version check (testing).
#
# Expected backend binary CLI (documented contract, see docs/INSTALL.md):
#   vireon serve        --config /etc/vireon/config.toml
#   vireon migrate      --config /etc/vireon/config.toml
#   vireon create-admin --config /etc/vireon/config.toml --username NAME
#                       (password read from VIREON_ADMIN_PASSWORD env var;
#                        prints "created" or "exists", never resets a password)
#   vireon backup       --config /etc/vireon/config.toml --output FILE
#   vireon restore      --config /etc/vireon/config.toml --input FILE
#   vireon --version
# Health endpoint: GET http://127.0.0.1:<panel-port>/healthz -> HTTP 200.
#
# This installer installs ONLY the panel. It does not install any proxy/VPN
# core (sing-box, Hysteria2, WireGuard tools, MTProto proxy, ...), except
# the optional xray sidecar for xhttp inbounds when VIREON_INSTALL_XRAY=1
# (pinned + SHA-256 verified via scripts/install_xray.sh; sing-box has no
# xhttp transport and keeps serving every other protocol).

set -euo pipefail

readonly VIREON_USER="vireon"
readonly VIREON_GROUP="vireon"
readonly INSTALL_DIR="/opt/vireon"
readonly BIN_DIR="/opt/vireon/bin"
readonly FRONTEND_DEST="/opt/vireon/frontend"
readonly CONFIG_DIR="/etc/vireon"
readonly CONFIG_FILE="/etc/vireon/config.toml"
readonly ENV_FILE="/etc/vireon/vireon.env"
readonly SECRET_FILE="/etc/vireon/secret.key"
readonly DATA_DIR="/var/lib/vireon"
readonly BACKUP_DIR="/var/lib/vireon/backups"
readonly LOG_DIR="/var/log/vireon"
readonly UNIT_PATH="/etc/systemd/system/vireon.service"
readonly CTL_DEST="/usr/local/bin/vireonctl"

PANEL_PORT="${VIREON_PANEL_PORT:-8080}"
ENTRY_MODE="${VIREON_MODE:-legacy}"
ENTRY_PORT="${VIREON_ENTRY_PORT:-443}"
PUBLIC_IP="${VIREON_PUBLIC_IP:-}"
PANEL_BIND="${VIREON_PANEL_BIND:-0.0.0.0}"
ADMIN_USERNAME="${VIREON_ADMIN_USERNAME:-admin}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname -- "${SCRIPT_DIR}")"
TMP_WORK=""

log()  { printf '[azarakhsh] %s\n' "$*"; }
warn() { printf '[azarakhsh] WARNING: %s\n' "$*" >&2; }
die()  { printf '[azarakhsh] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [[ -n "${TMP_WORK}" && -d "${TMP_WORK}" ]]; then
        rm -rf -- "${TMP_WORK}"
    fi
}
trap cleanup EXIT

# --- validation helpers (no user input ever reaches a shell command string) ---

validate_port() {
    local port="$1"
    [[ "${port}" =~ ^[0-9]+$ ]] || die "Invalid port: ${port}"
    (( port >= 1 && port <= 65535 )) || die "Port out of range: ${port}"
}

validate_username() {
    [[ "$1" =~ ^[A-Za-z0-9_.-]{1,64}$ ]] || die "Invalid admin username: $1"
}

validate_bind() {
    [[ "$1" =~ ^[0-9A-Za-z.:_-]+$ ]] || die "Invalid bind address: $1"
}

validate_entry() {
    case "${ENTRY_MODE}" in legacy|ip|domain) ;; *) die "VIREON_MODE must be legacy, ip or domain";; esac
    validate_port "${ENTRY_PORT}"
    if [[ "${ENTRY_MODE}" != "legacy" ]]; then
        [[ "${ENTRY_PORT}" != "22" && "${ENTRY_PORT}" != "${PANEL_PORT}" ]] \
            || die "Entry port ${ENTRY_PORT} collides with SSH/panel port; choose another"
    fi
    if [[ "${ENTRY_MODE}" == "ip" ]]; then
        [[ "${PUBLIC_IP}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] \
            || die "IP mode needs VIREON_PUBLIC_IP=<public IPv4>"
    fi
    if [[ "${ENTRY_MODE}" == "domain" && -z "${VIREON_FRONT_DOMAIN:-}${VIREON_DOMAIN:-}" ]]; then
        die "Domain mode needs VIREON_FRONT_DOMAIN=<domain>"
    fi
    # Port Manager install-time check: entry port already listening?
    if [[ "${ENTRY_MODE}" != "legacy" ]] && command -v ss >/dev/null 2>&1; then
        if ss -ltn "( sport = :${ENTRY_PORT} )" 2>/dev/null | grep -q LISTEN; then
            warn "Entry port ${ENTRY_PORT}/tcp is already listening; the entry listener (nginx) will fail to bind until it is free."
        fi
    fi
}

validate_enabled_ports() {
    local entry port proto
    for entry in ${VIREON_ENABLED_PORTS:-}; do
        [[ "${entry}" =~ ^[0-9]+/(tcp|udp)$ ]] \
            || die "Invalid VIREON_ENABLED_PORTS entry '${entry}' (expected e.g. 443/tcp)"
        port="${entry%%/*}"
        proto="${entry##*/}"
        validate_port "${port}"
        [[ "${proto}" == "tcp" || "${proto}" == "udp" ]] || die "Invalid protocol: ${proto}"
    done
}

# --- preflight checks ---------------------------------------------------------

check_root() {
    [[ "${EUID}" -eq 0 ]] || die "Run as root (sudo bash installer/install.sh)."
}

check_os() {
    [[ -r /etc/os-release ]] || die "Cannot read /etc/os-release."
    local os_id="" os_version="" key value
    while IFS='=' read -r key value; do
        value="${value%\"}"
        value="${value#\"}"
        case "${key}" in
            ID) os_id="${value}" ;;
            VERSION_ID) os_version="${value}" ;;
        esac
    done < /etc/os-release
    if [[ "${os_id}" != "ubuntu" ]] || [[ "${os_version}" != "22.04" && "${os_version}" != "24.04" ]]; then
        if [[ "${VIREON_ALLOW_UNSUPPORTED_OS:-0}" == "1" ]]; then
            warn "Unsupported OS '${os_id} ${os_version}' — continuing because VIREON_ALLOW_UNSUPPORTED_OS=1."
        else
            die "Unsupported OS '${os_id} ${os_version}'. AZARAKHSH supports Ubuntu 22.04 and 24.04."
        fi
    fi
    log "OS check passed: Ubuntu ${os_version}."
}

check_arch() {
    local arch
    arch="$(uname -m)"
    case "${arch}" in
        x86_64|aarch64|arm64) log "Architecture check passed: ${arch}." ;;
        *) die "Unsupported architecture '${arch}'. Supported: x86_64, arm64." ;;
    esac
}

check_resources() {
    local mem_kb mem_mb disk_free_mb cpu_count
    mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    mem_mb=$(( mem_kb / 1024 ))
    if (( mem_mb < 512 )); then
        die "Not enough RAM: ${mem_mb} MB (minimum 512 MB, recommended 1 GB)."
    elif (( mem_mb < 900 )); then
        warn "Low RAM: ${mem_mb} MB. 1 GB is recommended for ~100 users."
    else
        log "RAM check passed: ${mem_mb} MB."
    fi

    cpu_count="$(nproc 2>/dev/null || printf '1')"
    log "CPU cores detected: ${cpu_count} (1 is enough)."

    disk_free_mb="$(df -Pm /opt 2>/dev/null | awk 'NR==2 {print $4}')"
    if [[ "${disk_free_mb}" =~ ^[0-9]+$ ]] && (( disk_free_mb < 1024 )); then
        die "Not enough free disk on /opt: ${disk_free_mb} MB (minimum 1024 MB)."
    fi
    log "Disk check passed: ${disk_free_mb:-unknown} MB free on /opt."
}

check_systemd() {
    command -v systemctl >/dev/null 2>&1 || die "systemctl not found; systemd is required."
    [[ -d /run/systemd/system ]] || warn "systemd does not appear to be PID 1; service start may fail."
}

# --- installation steps -------------------------------------------------------

install_deps() {
    log "Installing system dependencies (panel only, no proxy/VPN cores)..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        ca-certificates curl tar gzip openssl sqlite3 iproute2 >/dev/null
    log "Dependencies installed."
}

create_user_and_dirs() {
    if ! getent group "${VIREON_GROUP}" >/dev/null; then
        groupadd --system "${VIREON_GROUP}"
        log "Created system group '${VIREON_GROUP}'."
    fi
    if ! id -u "${VIREON_USER}" >/dev/null 2>&1; then
        useradd --system --gid "${VIREON_GROUP}" \
            --home-dir "${DATA_DIR}" --no-create-home \
            --shell /usr/sbin/nologin "${VIREON_USER}"
        log "Created system user '${VIREON_USER}' (no login shell)."
    fi

    install -d -o root -g "${VIREON_GROUP}" -m 0755 "${INSTALL_DIR}" "${BIN_DIR}"
    install -d -o root -g "${VIREON_GROUP}" -m 0750 "${CONFIG_DIR}"
    install -d -o "${VIREON_USER}" -g "${VIREON_GROUP}" -m 0750 \
        "${DATA_DIR}" "${BACKUP_DIR}" "${LOG_DIR}"
    log "Directories ready: ${INSTALL_DIR} ${CONFIG_DIR} ${DATA_DIR}."
}

# Resolve the source binary + frontend into TMP_WORK. Sets SRC_BINARY and
# SRC_FRONTEND (empty SRC_FRONTEND means: binary embeds assets / none given).
SRC_BINARY=""
SRC_FRONTEND=""

fetch_release() {
    local url="$1"
    [[ "${url}" == https://* ]] || die "VIREON_RELEASE_URL must be an https:// URL."
    local tarball="${TMP_WORK}/release.tar.gz"
    log "Downloading release tarball..."
    curl --fail --location --proto '=https' --tlsv1.2 \
        --output "${tarball}" "${url}"

    if [[ -n "${VIREON_RELEASE_SHA256:-}" ]]; then
        [[ "${VIREON_RELEASE_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]] \
            || die "VIREON_RELEASE_SHA256 must be 64 hex characters."
        printf '%s  %s\n' "${VIREON_RELEASE_SHA256}" "${tarball}" \
            | sha256sum --check --quiet - \
            || die "Release checksum mismatch. Aborting."
        log "Release checksum verified."
    elif [[ "${VIREON_ALLOW_UNVERIFIED_RELEASE:-0}" == "1" ]]; then
        warn "Installing an UNVERIFIED release (VIREON_ALLOW_UNVERIFIED_RELEASE=1)."
    else
        die "Set VIREON_RELEASE_SHA256 for the release tarball, or explicitly set VIREON_ALLOW_UNVERIFIED_RELEASE=1."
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
}

resolve_sources() {
    TMP_WORK="$(mktemp -d)"

    if [[ -n "${VIREON_RELEASE_URL:-}" ]]; then
        fetch_release "${VIREON_RELEASE_URL}"
    elif [[ -n "${VIREON_BINARY_PATH:-}" ]]; then
        [[ -f "${VIREON_BINARY_PATH}" ]] || die "VIREON_BINARY_PATH not found: ${VIREON_BINARY_PATH}"
        SRC_BINARY="${VIREON_BINARY_PATH}"
    elif [[ -f "${REPO_DIR}/backend/target/release/vireon" ]]; then
        SRC_BINARY="${REPO_DIR}/backend/target/release/vireon"
    elif [[ -f "${SCRIPT_DIR}/vireon" ]]; then
        SRC_BINARY="${SCRIPT_DIR}/vireon"
    else
        die "No vireon binary found. Build the backend first, or set VIREON_BINARY_PATH / VIREON_RELEASE_URL."
    fi
    log "Binary source: ${SRC_BINARY}"

    if [[ "${VIREON_FRONTEND_DIR:-}" == "none" ]]; then
        SRC_FRONTEND=""
        log "Frontend: none (binary is expected to embed its assets)."
    elif [[ -n "${VIREON_FRONTEND_DIR:-}" ]]; then
        [[ -d "${VIREON_FRONTEND_DIR}" ]] || die "VIREON_FRONTEND_DIR not found: ${VIREON_FRONTEND_DIR}"
        SRC_FRONTEND="${VIREON_FRONTEND_DIR}"
    elif [[ -n "${SRC_FRONTEND}" ]]; then
        : # already provided by the release tarball
    elif [[ -d "${REPO_DIR}/frontend/dist" ]]; then
        SRC_FRONTEND="${REPO_DIR}/frontend/dist"
    elif [[ -d "${SCRIPT_DIR}/frontend-dist" ]]; then
        SRC_FRONTEND="${SCRIPT_DIR}/frontend-dist"
    elif [[ -d "${SCRIPT_DIR}/dist" ]]; then
        SRC_FRONTEND="${SCRIPT_DIR}/dist"
    else
        warn "No frontend assets found; continuing (binary may embed them). Set VIREON_FRONTEND_DIR to install assets."
        SRC_FRONTEND=""
    fi
    [[ -n "${SRC_FRONTEND}" ]] && log "Frontend source: ${SRC_FRONTEND}"
    return 0
}

install_binary_and_frontend() {
    local dest="${BIN_DIR}/vireon"
    if [[ -f "${dest}" ]]; then
        cp -a -- "${dest}" "${dest}.prev"
        log "Previous binary kept at ${dest}.prev (rollback copy)."
    fi
    install -o root -g "${VIREON_GROUP}" -m 0755 -- "${SRC_BINARY}" "${dest}.new"
    mv -f -- "${dest}.new" "${dest}"
    log "Installed binary: ${dest}"

    if [[ -n "${SRC_FRONTEND}" ]]; then
        rm -rf -- "${FRONTEND_DEST}.new"
        mkdir -p "${FRONTEND_DEST}.new"
        cp -a -- "${SRC_FRONTEND}/." "${FRONTEND_DEST}.new/"
        rm -rf -- "${FRONTEND_DEST}.old"
        if [[ -d "${FRONTEND_DEST}" ]]; then
            mv -- "${FRONTEND_DEST}" "${FRONTEND_DEST}.old"
        fi
        mv -- "${FRONTEND_DEST}.new" "${FRONTEND_DEST}"
        rm -rf -- "${FRONTEND_DEST}.old"
        chown -R root:"${VIREON_GROUP}" "${FRONTEND_DEST}"
        chmod -R a+rX "${FRONTEND_DEST}"
        log "Installed frontend assets: ${FRONTEND_DEST}"
    else
        install -d -o root -g "${VIREON_GROUP}" -m 0755 "${FRONTEND_DEST}"
    fi
}

write_config_if_absent() {
    if [[ -f "${CONFIG_FILE}" ]]; then
        log "Keeping existing config: ${CONFIG_FILE}"
    else
        umask 027
        cat > "${CONFIG_FILE}" <<EOF
# AZARAKHSH panel configuration. Created by installer/install.sh.
# Re-running the installer never overwrites this file.
[panel]
bind = "${PANEL_BIND}"
port = ${PANEL_PORT}
frontend_dir = "${FRONTEND_DEST}"

[database]
path = "${DATA_DIR}/vireon.db"

[paths]
data_dir = "${DATA_DIR}"
backup_dir = "${BACKUP_DIR}"
log_dir = "${LOG_DIR}"
secret_file = "${SECRET_FILE}"
EOF
        chown root:"${VIREON_GROUP}" "${CONFIG_FILE}"
        chmod 0640 "${CONFIG_FILE}"
        log "Wrote config: ${CONFIG_FILE}"
    fi

    if [[ -f "${ENV_FILE}" ]]; then
        log "Keeping existing environment file: ${ENV_FILE}"
    else
        umask 027
        cat > "${ENV_FILE}" <<EOF
VIREON_CONFIG=${CONFIG_FILE}
VIREON_PANEL_PORT=${PANEL_PORT}
VIREON_DATA_DIR=${DATA_DIR}
RUST_LOG=info
EOF
        chown root:"${VIREON_GROUP}" "${ENV_FILE}"
        chmod 0640 "${ENV_FILE}"
        log "Wrote environment file: ${ENV_FILE}"
    fi

    # Append entry settings to existing env files too (migration-safe:
    # only keys that are absent are added; nothing is overwritten).
    if [[ "${ENTRY_MODE}" != "legacy" ]]; then
        grep -q '^VIREON_ENTRY_MODE=' "${ENV_FILE}" 2>/dev/null || printf 'VIREON_ENTRY_MODE=%s\n' "${ENTRY_MODE}" >> "${ENV_FILE}"
        grep -q '^VIREON_ENTRY_PORT=' "${ENV_FILE}" 2>/dev/null || printf 'VIREON_ENTRY_PORT=%s\n' "${ENTRY_PORT}" >> "${ENV_FILE}"
        if [[ -n "${PUBLIC_IP}" ]]; then
            grep -q '^VIREON_PUBLIC_IP=' "${ENV_FILE}" 2>/dev/null || printf 'VIREON_PUBLIC_IP=%s\n' "${PUBLIC_IP}" >> "${ENV_FILE}"
        fi
        if [[ -n "${VIREON_FRONT_DOMAIN:-}" ]]; then
            grep -q '^VIREON_FRONT_DOMAIN=' "${ENV_FILE}" 2>/dev/null || printf 'VIREON_FRONT_DOMAIN=%s\n' "${VIREON_FRONT_DOMAIN}" >> "${ENV_FILE}"
            grep -q '^VIREON_FRONT_PORT=' "${ENV_FILE}" 2>/dev/null || printf 'VIREON_FRONT_PORT=%s\n' "${ENTRY_PORT}" >> "${ENV_FILE}"
        fi
    fi

    if [[ -f "${SECRET_FILE}" ]]; then
        log "Keeping existing secret key."
    else
        umask 077
        openssl rand -hex 32 > "${SECRET_FILE}"
        chown root:"${VIREON_GROUP}" "${SECRET_FILE}"
        chmod 0640 "${SECRET_FILE}"
        log "Generated secret key: ${SECRET_FILE} (never printed)."
    fi
}

# The unit text here must stay in sync with installer/vireon.service
# (tests/installer_static_test.sh checks the hardening directives in both).
write_systemd_unit() {
    if [[ -f "${SCRIPT_DIR}/vireon.service" ]]; then
        install -o root -g root -m 0644 -- "${SCRIPT_DIR}/vireon.service" "${UNIT_PATH}"
        log "Installed systemd unit from installer/vireon.service."
    else
        cat > "${UNIT_PATH}" <<'UNIT'
[Unit]
Description=AZARAKHSH panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vireon
Group=vireon
WorkingDirectory=/var/lib/vireon
EnvironmentFile=/etc/vireon/vireon.env
ExecStart=/opt/vireon/bin/vireon serve --config /etc/vireon/config.toml
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s

# Hardening: the panel runs unprivileged. Managing proxy cores or binding
# privileged ports, if ever needed, belongs in a separate privileged helper,
# not in this unit.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/vireon /var/log/vireon
ReadOnlyPaths=/opt/vireon /etc/vireon

# Resource limits (sized for a 1 CPU / 1 GB host).
LimitNOFILE=65535
MemoryMax=768M
CPUQuota=90%
TasksMax=512

StandardOutput=journal
StandardError=journal
SyslogIdentifier=vireon

[Install]
WantedBy=multi-user.target
UNIT
        chmod 0644 "${UNIT_PATH}"
        log "Installed embedded systemd unit."
    fi
    systemctl daemon-reload
}

install_xray_sidecar_if_requested() {
    # Opt-in only: xhttp inbounds need the xray sidecar (sing-box has
    # no xhttp). Default install stays panel-only.
    if [[ "${VIREON_INSTALL_XRAY:-0}" != "1" ]]; then
        return 0
    fi
    local src="${REPO_DIR}/scripts/install_xray.sh"
    if [[ ! -f "${src}" ]]; then
        die "VIREON_INSTALL_XRAY=1 but scripts/install_xray.sh not found."
    fi
    bash "${src}" "${INSTALL_DIR}/xray"
    # Idle config so the unit can start before the first sync.
    if [[ ! -f "${INSTALL_DIR}/xray.json" ]]; then
        printf '{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}\n' \
            > "${INSTALL_DIR}/xray.json"
        chown "${VIREON_USER}:${VIREON_GROUP}" "${INSTALL_DIR}/xray.json"
        chmod 0640 "${INSTALL_DIR}/xray.json"
    fi
    if [[ -f "${REPO_DIR}/installer/vireon-xray.service" ]]; then
        install -o root -g root -m 0644 -- \
            "${REPO_DIR}/installer/vireon-xray.service" \
            /etc/systemd/system/vireon-xray.service
        systemctl daemon-reload || true
        systemctl enable --now vireon-xray || \
            warn "vireon-xray unit installed but failed to start; check: systemctl status vireon-xray"
    fi
    log "xray sidecar installed; sync watcher must run scripts/sync_xray.py with VIREON_XRAY_RESTART_CMD='systemctl restart vireon-xray'."
}

install_vireonctl() {
    local src=""
    if [[ -f "${REPO_DIR}/scripts/vireonctl.sh" ]]; then
        src="${REPO_DIR}/scripts/vireonctl.sh"
    elif [[ -f "${SCRIPT_DIR}/vireonctl" ]]; then
        src="${SCRIPT_DIR}/vireonctl"
    elif [[ -f "${SCRIPT_DIR}/vireonctl.sh" ]]; then
        src="${SCRIPT_DIR}/vireonctl.sh"
    fi
    if [[ -n "${src}" ]]; then
        install -o root -g root -m 0755 -- "${src}" "${CTL_DEST}"
        log "Installed management CLI: ${CTL_DEST} (vireonctl status|logs|backup|...)"
    else
        warn "vireonctl script not found next to the installer; skipping."
    fi
}

run_migrations() {
    # Upgrade path: back up the existing database BEFORE migrating.
    # (The binary also snapshots <db>.pre-upgrade-*.bak itself when
    # migrations are pending; this bundle is the operator-visible copy.)
    if [[ -s "${DATA_DIR}/vireon.db" ]]; then
        local pre_backup="${BACKUP_DIR}/vireon-pre-upgrade-$(date +%Y%m%d-%H%M%S).tar.gz"
        log "Existing database found; backing up before migration: ${pre_backup}"
        install -d -o "${VIREON_USER}" -g "${VIREON_GROUP}" -m 0750 "${BACKUP_DIR}"
        if ! runuser -u "${VIREON_USER}" -- "${BIN_DIR}/vireon" backup \
                --config "${CONFIG_FILE}" --output "${pre_backup}"; then
            die "Pre-upgrade backup failed; migration aborted, database untouched."
        fi
        chmod 0600 "${pre_backup}" 2>/dev/null || true
        log "Pre-upgrade backup created: ${pre_backup}"
    fi
    log "Running database migrations (vireon migrate)..."
    # Run as the service user so the DB files are owned correctly.
    runuser -u "${VIREON_USER}" -- "${BIN_DIR}/vireon" migrate --config "${CONFIG_FILE}"
    log "Migrations done."
}

# Prints the initial login info. Sets ADMIN_PASSWORD_TO_SHOW only when a new
# admin was actually created with a generated password.
ADMIN_CREATED="no"
ADMIN_PASSWORD_TO_SHOW=""

create_initial_admin() {
    local generated="no" password output
    if [[ -n "${VIREON_ADMIN_PASSWORD:-}" ]]; then
        password="${VIREON_ADMIN_PASSWORD}"
    else
        password="$(openssl rand -base64 18 | tr -d '\n')"
        generated="yes"
    fi

    # Contract: create-admin reads the password from the environment (never
    # argv, so it cannot leak via the process list), prints "created" or
    # "exists", and never resets an existing admin's password.
    # Exported (not passed as argv) so it cannot leak via the process list;
    # runuser without "-" preserves the environment for the service user.
    export VIREON_ADMIN_PASSWORD="${password}"
    output="$(runuser -u "${VIREON_USER}" -- \
        "${BIN_DIR}/vireon" create-admin --config "${CONFIG_FILE}" \
        --username "${ADMIN_USERNAME}")"
    unset VIREON_ADMIN_PASSWORD

    case "${output}" in
        *created*)
            ADMIN_CREATED="yes"
            if [[ "${generated}" == "yes" ]]; then
                ADMIN_PASSWORD_TO_SHOW="${password}"
            fi
            log "Initial admin '${ADMIN_USERNAME}' created."
            ;;
        *exists*)
            log "Admin account already exists; password left unchanged."
            ;;
        *)
            warn "Unexpected create-admin output; check the admin account manually."
            ;;
    esac
}

configure_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then
        log "ufw not installed; skipping firewall rules."
        return 0
    fi
    if ! ufw status 2>/dev/null | grep -qi '^Status: active'; then
        log "ufw is not active; not enabling it and not adding rules."
        log "If you enable ufw later, allow the panel port: ufw allow ${PANEL_PORT}/tcp"
        return 0
    fi
    # Only ports that are actually enabled get a rule: the panel port plus
    # whatever the operator listed in VIREON_ENABLED_PORTS.
    ufw allow "${PANEL_PORT}/tcp" comment 'AZARAKHSH panel' >/dev/null
    log "ufw: allowed ${PANEL_PORT}/tcp (panel)."
    local entry
    if [[ "${ENTRY_MODE}" != "legacy" ]]; then
        ufw allow "${ENTRY_PORT}/tcp" comment 'AZARAKHSH entry' >/dev/null
        log "ufw: allowed ${ENTRY_PORT}/tcp (entry)."
    fi
    for entry in ${VIREON_ENABLED_PORTS:-}; do
        ufw allow "${entry}" comment 'AZARAKHSH enabled port' >/dev/null
        log "ufw: allowed ${entry}."
    done
}

start_service() {
    systemctl enable vireon.service >/dev/null
    systemctl restart vireon.service
    log "Service vireon.service enabled and (re)started."
}

health_check() {
    local url="http://127.0.0.1:${PANEL_PORT}/healthz" attempt
    log "Waiting for panel health check: ${url}"
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if curl --fail --silent --max-time 3 "${url}" >/dev/null 2>&1; then
            log "Health check passed."
            return 0
        fi
        sleep 2
    done
    warn "Health check failed after 30s. Recent logs:"
    journalctl -u vireon.service -n 50 --no-pager >&2 || true
    die "AZARAKHSH did not become healthy. Fix the error above, then re-run the installer (it is idempotent)."
}

print_login_info() {
    local host
    if [[ -n "${VIREON_DOMAIN:-}" ]]; then
        host="${VIREON_DOMAIN}"
    else
        host="$(hostname -I 2>/dev/null | awk '{print $1}')"
        [[ -n "${host}" ]] || host="<server-ip>"
    fi
    printf '\n============================================================\n'
    printf ' AZARAKHSH panel is installed and healthy.\n'
    printf ' URL:      http://%s:%s/\n' "${host}" "${PANEL_PORT}"
    if [[ "${ADMIN_CREATED}" == "yes" ]]; then
        printf ' Username: %s\n' "${ADMIN_USERNAME}"
        if [[ -n "${ADMIN_PASSWORD_TO_SHOW}" ]]; then
            printf ' Password: %s\n' "${ADMIN_PASSWORD_TO_SHOW}"
            printf ' (generated — shown only once, store it now and change it after first login)\n'
        else
            printf ' Password: (the VIREON_ADMIN_PASSWORD you provided)\n'
        fi
    else
        printf ' Username: %s (existing account, password unchanged)\n' "${ADMIN_USERNAME}"
    fi
    printf ' Manage:   vireonctl status | logs | backup | update | repair\n'
    if [[ "${ENTRY_MODE}" == "ip" ]]; then
        printf ' Entry:    IP mode %s:%s (no domain needed). Create IP-mode\n' "${PUBLIC_IP}" "${ENTRY_PORT}"
        printf '           inbounds in the panel; entry listener template:\n'
        printf '           installer/nginx-entry-ip.conf.example\n'
    elif [[ "${ENTRY_MODE}" == "domain" ]]; then
        printf ' Entry:    Domain mode %s:%s\n' "${VIREON_FRONT_DOMAIN:-${VIREON_DOMAIN:-}}" "${ENTRY_PORT}"
    fi
    printf ' Note:     put the panel behind HTTPS (reverse proxy) before\n'
    printf '           exposing it to the internet. See docs/SECURITY.md.\n'
    printf '============================================================\n\n'
}

main() {
    validate_port "${PANEL_PORT}"
    validate_username "${ADMIN_USERNAME}"
    validate_bind "${PANEL_BIND}"
    validate_enabled_ports
    validate_entry

    check_root
    check_os
    check_arch
    check_resources
    check_systemd

    resolve_sources
    install_deps
    create_user_and_dirs
    install_binary_and_frontend
    install_xray_sidecar_if_requested
    write_config_if_absent
    write_systemd_unit
    install_vireonctl
    run_migrations
    create_initial_admin
    configure_firewall
    start_service
    health_check
    print_login_info
}

main "$@"
