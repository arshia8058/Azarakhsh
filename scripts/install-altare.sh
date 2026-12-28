#!/usr/bin/env bash
# AZARAKHSH — one-command installer / نصب‌کننده یک‌فرمانی آذرخش
#
# Paste ONE command in the Altare console (or any Ubuntu 22.04/24.04
# root shell) and everything is installed: prerequisites, panel,
# cores (sing-box/telemt/xray/sudoku/v2ray-plugin), nginx, watcher,
# telemetry agent, settings and inbounds. See docs/INSTALL-FA.md.
#
#   curl -fsSL https://raw.githubusercontent.com/arshia8058/Azarakhsh/clean/scripts/install-altare.sh | bash
#
# Options (flags or AZARAKHSH_* env):
#   --domain panel.example.go.altare.global   backcompat: panel+front
#   --panel-domain panel.example.com          panel hostname only
#   --front-domain vireon.example.com         client front hostname
#                                             (Cloudflare Tunnel /
#                                             direct front; links/SNI)
#   --direct-host 203.0.113.10                host IP/own domain for
#                                             UDP/raw protocols; never
#                                             a *.go.altare.global proxy
#   --front-port 443                          client-facing front port
#   --cloudflared-token-file PATH             tunnel token file
#                                             (default <dir>/cloudflared.token)
#   --ports 27623,27629,27635,27636           allocated ports (first = primary)
#   --admin-user arshia                       first admin username
#   --panel-port 18080                        loopback panel port
#   --version 0.5.2                           pin a release (default: latest)
#   --install-dir /opt/vireon-test            install directory
#   --dry-run                                 print the plan, change nothing
#
# Idempotent: re-running upgrades the panel/scripts and re-applies
# settings; it never wipes the database, secret or admin password.
# Re-running without domain/port flags PRESERVES the existing
# env.sh values (panel/front/direct/front-port/allocated ports/
# admin/panel port) and the panel settings/protocol hosts+ports;
# pass the flags above to change them deliberately.
# Hysteria2/Sudoku cores run enabled but UNVERIFIED: subscription
# links stay withheld until an admin confirms a real phone test.
# No OpenVPN. No hardcoded secrets: admin password and agent token
# are generated on the server and stored mode 600.
set -euo pipefail

REPO="arshia8058/Azarakhsh"
DRY_RUN=0
DOMAIN="${AZARAKHSH_DOMAIN:-}"
PANEL_DOMAIN_IN="${AZARAKHSH_PANEL_DOMAIN:-}"
FRONT_DOMAIN_IN="${AZARAKHSH_FRONT_DOMAIN:-}"
DIRECT_HOST_IN="${AZARAKHSH_DIRECT_HOST:-}"
FRONT_PORT_IN="${AZARAKHSH_FRONT_PORT:-}"
CLOUDFLARED_TOKEN_FILE_IN="${AZARAKHSH_CLOUDFLARED_TOKEN_FILE:-}"
PORTS_CSV="${AZARAKHSH_PORTS:-}"
ADMIN_USER_IN="${AZARAKHSH_ADMIN_USER:-}"
VERSION="${AZARAKHSH_VERSION:-}"
INSTALL_DIR="${AZARAKHSH_INSTALL_DIR:-}"
PANEL_PORT_IN="${AZARAKHSH_PANEL_PORT:-}"
EXPLICIT_CONFIG=0
EXPLICIT_PORTS=0
[ -n "$DOMAIN$PANEL_DOMAIN_IN$FRONT_DOMAIN_IN$DIRECT_HOST_IN$FRONT_PORT_IN" ] && EXPLICIT_CONFIG=1
[ -n "$PORTS_CSV" ] && EXPLICIT_PORTS=1

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --domain) DOMAIN="$2"; EXPLICIT_CONFIG=1; shift 2 ;;
    --panel-domain) PANEL_DOMAIN_IN="$2"; EXPLICIT_CONFIG=1; shift 2 ;;
    --front-domain) FRONT_DOMAIN_IN="$2"; EXPLICIT_CONFIG=1; shift 2 ;;
    --direct-host) DIRECT_HOST_IN="$2"; EXPLICIT_CONFIG=1; shift 2 ;;
    --front-port) FRONT_PORT_IN="$2"; EXPLICIT_CONFIG=1; shift 2 ;;
    --cloudflared-token-file) CLOUDFLARED_TOKEN_FILE_IN="$2"; shift 2 ;;
    --ports) PORTS_CSV="$2"; EXPLICIT_PORTS=1; shift 2 ;;
    --admin-user) ADMIN_USER_IN="$2"; shift 2 ;;
    --panel-port) PANEL_PORT_IN="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,45p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

VERSION="${VERSION#v}"  # accept --version v0.5.2 and 0.5.2
say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
warn() { printf '!! %s\n' "$*" >&2; }
die()  { printf 'خطا / ERROR: %s\n' "$*" >&2; exit 1; }

normalize_domain() {
  local v="$1"
  v="${v#https://}"; v="${v#http://}"; v="${v%/}"
  printf '%s' "$v"
}
is_go_altare_host() {
  case "$1" in go.altare.global|*.go.altare.global) return 0 ;; *) return 1 ;; esac
}
is_ipv4() {
  local IFS=. part
  set -- $1
  [ $# -eq 4 ] || return 1
  for part in "$@"; do
    case "$part" in ''|*[!0-9]*) return 1 ;; esac
    [ "$part" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}
valid_hostname() {
  case "$1" in
    ''|*[!A-Za-z0-9.-]*|.*|*.|*..*|-*|*-) return 1 ;;
    *) return 0 ;;
  esac
}
assert_domain() { # value, label
  [ -z "$1" ] && return 0
  valid_hostname "$1" || die "$2 نامعتبر / invalid $2: $1"
  is_ipv4 "$1" && die "$2 باید دامنه باشد نه IP / $2 must be a domain, not an IP: $1"
  return 0
}
assert_port() { # value, label
  case "$1" in ''|*[!0-9]*|??????*) die "$2 نامعتبر / invalid $2: $1" ;; esac
  if [ "$1" -lt 1 ] || [ "$1" -gt 65535 ]; then
    die "$2 خارج از بازه / $2 out of range: $1"
  fi
}

# ---------- environment detection / تشخیص محیط ----------
IS_ALTARE=0
if [ -n "${SERVER_PORT:-}" ] || [ -d /home/container ] || [ -d ./.sandbox ]; then
  IS_ALTARE=1
fi
HAS_SYSTEMD=0
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  HAS_SYSTEMD=1
fi
if [ "$IS_ALTARE" = 1 ]; then HAS_SYSTEMD=0; fi

if [ -z "$INSTALL_DIR" ]; then
  if [ "$IS_ALTARE" = 1 ]; then INSTALL_DIR=/opt/vireon-test; else INSTALL_DIR=/opt/azarakhsh; fi
fi

# ---------- preserve existing env on re-run ----------
# env.sh from the previous install is the record of the chosen
# panel/front/direct domains, front port, allocated ports, admin
# user and panel port. Explicit flags/env win; preserved values
# win over auto-detection/defaults, so a bare re-run (upgrade)
# cannot silently reset domains or ports.
PRESERVED_ENV=0
preserved_env_value() {
  [ -f "$INSTALL_DIR/env.sh" ] || return 0
  sed -n "s/^export $1=//p" "$INSTALL_DIR/env.sh" | tail -n 1 | tr -d '"\r '
}
if [ -f "$INSTALL_DIR/env.sh" ]; then PRESERVED_ENV=1; fi
PRESERVED_FRONT="$(normalize_domain "$(preserved_env_value VIREON_FRONT_DOMAIN)")"
PRESERVED_PANEL="$(normalize_domain "$(preserved_env_value VIREON_PANEL_DOMAIN)")"
PRESERVED_DIRECT="$(normalize_domain "$(preserved_env_value VIREON_DIRECT_HOST)")"
PRESERVED_FRONT_PORT="$(preserved_env_value VIREON_FRONT_PORT)"
PRESERVED_PORTS="$(preserved_env_value VIREON_ALLOCATED_PORTS)"
PRESERVED_ADMIN="$(preserved_env_value VIREON_PANEL_USERNAME)"
PRESERVED_TOKEN_FILE="$(preserved_env_value VIREON_CLOUDFLARED_TOKEN_FILE)"
PRESERVED_PANEL_PORT=""
case "$(preserved_env_value VIREON_PANEL_URL)" in
  http://127.0.0.1:*) PRESERVED_PANEL_PORT="$(preserved_env_value VIREON_PANEL_URL | sed 's|.*:||')" ;;
esac

PANEL_PORT="${PANEL_PORT_IN:-${PRESERVED_PANEL_PORT:-18080}}"
assert_port "$PANEL_PORT" "panel port"
ADMIN_USER="${ADMIN_USER_IN:-${PRESERVED_ADMIN:-arshia}}"
FRONT_PORT="${FRONT_PORT_IN:-${PRESERVED_FRONT_PORT:-443}}"
assert_port "$FRONT_PORT" "front port"
CLOUDFLARED_TOKEN_FILE="${CLOUDFLARED_TOKEN_FILE_IN:-${PRESERVED_TOKEN_FILE:-$INSTALL_DIR/cloudflared.token}}"

DOMAIN="$(normalize_domain "$DOMAIN")"
PANEL_DOMAIN="$(normalize_domain "${PANEL_DOMAIN_IN:-$DOMAIN}")"
[ -n "$PANEL_DOMAIN" ] || PANEL_DOMAIN="${PRESERVED_PANEL:-$PRESERVED_FRONT}"
FRONT_DOMAIN="$(normalize_domain "${FRONT_DOMAIN_IN:-$DOMAIN}")"
[ -n "$FRONT_DOMAIN" ] || FRONT_DOMAIN="$PRESERVED_FRONT"
# Fresh install with only one of panel/front given: the other
# defaults to it (pre-split behaviour). A preserved split is kept.
[ -n "$FRONT_DOMAIN" ] || FRONT_DOMAIN="$PANEL_DOMAIN"
assert_domain "$PANEL_DOMAIN" "panel domain"
assert_domain "$FRONT_DOMAIN" "front domain"

# Direct host: UDP/raw protocols (WG/AWG/Hy2/Sudoku/SS-direct/
# MTProto raw) must dial the host IP or an own domain resolving
# to it. The go.altare HTTPS-proxy domain forwards none of that,
# so it is rejected loudly instead of emitting dead links.
SERVER_IP_NORM="$(normalize_domain "${SERVER_IP:-}")"
if [ -n "$SERVER_IP_NORM" ] && is_go_altare_host "$SERVER_IP_NORM"; then
  die "SERVER_IP دامنه پروکسی است و ترافیک UDP/خام را رد نمی‌کند / SERVER_IP is a proxied go.altare domain, not a direct host: $SERVER_IP_NORM (pass --direct-host <server IP>)"
fi
if [ -n "$SERVER_IP_NORM" ] && ! is_ipv4 "$SERVER_IP_NORM"; then
  warn "SERVER_IP یک IP نیست و نادیده گرفته شد / SERVER_IP is not an IP, ignoring it: $SERVER_IP_NORM"
  SERVER_IP_NORM=""
fi
DIRECT_HOST="$(normalize_domain "$DIRECT_HOST_IN")"
if [ -z "$DIRECT_HOST" ] && [ -n "$PRESERVED_DIRECT" ]; then
  DIRECT_HOST="$PRESERVED_DIRECT"
  # A preserved direct IP from a previous server is stale when
  # the host now reports a different SERVER_IP; a preserved
  # direct domain is a deliberate choice and is kept.
  if is_ipv4 "$DIRECT_HOST" && [ -n "$SERVER_IP_NORM" ] \
     && [ "$DIRECT_HOST" != "$SERVER_IP_NORM" ]; then
    warn "IP مستقیم قبلی با SERVER_IP فعلی فرق دارد؛ SERVER_IP استفاده شد / preserved direct IP differs from current SERVER_IP, using SERVER_IP"
    DIRECT_HOST="$SERVER_IP_NORM"
  fi
fi
[ -n "$DIRECT_HOST" ] || DIRECT_HOST="$SERVER_IP_NORM"
if [ -z "$DIRECT_HOST" ]; then
  # Own (non-proxy) panel/front domain resolves to the server;
  # a go.altare domain never does for UDP/raw traffic.
  if [ -n "$PANEL_DOMAIN" ] && ! is_go_altare_host "$PANEL_DOMAIN"; then
    DIRECT_HOST="$PANEL_DOMAIN"
  elif [ -n "$FRONT_DOMAIN" ] && ! is_go_altare_host "$FRONT_DOMAIN"; then
    DIRECT_HOST="$FRONT_DOMAIN"
  fi
fi
if [ -n "$DIRECT_HOST" ]; then
  if is_go_altare_host "$DIRECT_HOST"; then
    die "--direct-host دامنه پروکسی go.altare است؛ UDP/پورت خام از آن رد نمی‌شود / --direct-host is a proxied go.altare domain (UDP/raw ports do not pass it): $DIRECT_HOST"
  fi
  if ! is_ipv4 "$DIRECT_HOST" && ! valid_hostname "$DIRECT_HOST"; then
    die "direct host نامعتبر / invalid --direct-host: $DIRECT_HOST"
  fi
  if [ -n "$FRONT_DOMAIN" ] && [ "$DIRECT_HOST" = "$FRONT_DOMAIN" ] \
     && ! is_ipv4 "$DIRECT_HOST"; then
    warn "direct host همان front domain است؛ اگر front پشت Cloudflare پروکسی است UDP/خام رد نمی‌شود، IP سرور را بدهید / direct host equals front domain: if the front is Cloudflare-proxied, UDP/raw will not pass; pass the server IP as --direct-host"
  fi
else
  warn "direct host مشخص نیست؛ پروتکل‌های UDP/خام تا وقتی --direct-host یا SERVER_IP داده شود لینک سالم ندارند / no direct host known: UDP/raw protocol links stay broken until --direct-host <server IP> is given"
fi
PANEL_OR_FRONT="${PANEL_DOMAIN:-${FRONT_DOMAIN:-panel.example.go.altare.global}}"
FRONT_OR_PANEL="${FRONT_DOMAIN:-$PANEL_OR_FRONT}"

# ---------- ports / پورت‌ها ----------
# Priority: --ports > preserved env.sh ports > ALLOCATED_PORTS >
# SERVER_PORT > defaults. A bare re-run keeps its allocations.
if [ -z "$PORTS_CSV" ] && [ -n "$PRESERVED_PORTS" ]; then
  PORTS_CSV="$PRESERVED_PORTS"
fi
if [ -z "$PORTS_CSV" ] && [ -n "${ALLOCATED_PORTS:-}" ]; then
  PORTS_CSV="$ALLOCATED_PORTS"
fi
if [ -z "$PORTS_CSV" ]; then
  if [ -n "${SERVER_PORT:-}" ]; then PORTS_CSV="$SERVER_PORT";
  elif [ "$IS_ALTARE" = 1 ]; then PORTS_CSV="27623";
  else PORTS_CSV="443,8443,8444,8445"; fi
fi
# Ensure primary (SERVER_PORT) is first when known: the panel
# ingress forwards to the current primary allocation.
if [ -n "${SERVER_PORT:-}" ]; then
  case ",$PORTS_CSV," in
    *",$SERVER_PORT,"*) ;;
    *) warn "پورت اصلی فعلی در لیست قبلی نبود و اول اضافه شد / current SERVER_PORT was not in the preserved ports, prepending it"
       PORTS_CSV="$SERVER_PORT,$PORTS_CSV" ;;
  esac
fi
IFS=',' read -r -a PORTS <<< "$PORTS_CSV"
[ "$(printf '%s\n' "${PORTS[@]}" | sort | uniq -d | wc -l)" = 0 ] || die "پورت تکراری / duplicate allocated ports: $PORTS_CSV"
for p in "${PORTS[@]}"; do
  assert_port "$p" "allocated port"
  if [ "$p" = 18081 ]; then
    die "پورت 18081 برای بلوک front داخلی (127.0.0.1:18081) رزرو است / allocated port 18081 collides with the dedicated nginx front block 127.0.0.1:18081"
  fi
done
if [ "$PANEL_PORT" = 18081 ] || [ "$FRONT_PORT" = 18081 ]; then
  die "پورت 18081 برای بلوک front داخلی رزرو است / port 18081 is reserved for the dedicated nginx front block"
fi
P1="${PORTS[0]}"                 # panel + HTTPS domain + Hy2(UDP, gated off)
P2="${PORTS[1]:-}"               # MTProto stream (TCP) + WireGuard (UDP)
P3="${PORTS[2]:-}"               # Shadowsocks direct (TCP) + AmneziaWG (UDP)
P4="${PORTS[3]:-}"               # Sudoku (TCP)
# With fewer allocations, degrade honestly instead of colliding:
#  1 port : panel/WS + WG(UDP on P1); MTProto/Sudoku off.
#  2 ports: + MTProto/WG on P2, AWG(UDP on P1); SS via WS; Sudoku off.
#  3 ports: + SS direct/AWG on P3; Sudoku off.
WG_PORT="${P2:-$P1}"
AWG_PORT="${P3:-$P1}"
# AWG proxy and sing-box WG cannot share one UDP port: with a single
# allocation AWG stays off (WG keeps the port).
AWG_ENABLED=1
if [ "$AWG_PORT" = "$WG_PORT" ]; then AWG_ENABLED=0; fi
MTPROTO_PORT="${P2:-}"
SS_PORT="${P3:-}"
SUDOKU_PORT="${P4:-}"
HY2_PORT="$P1"
APPLY_CONFIG=0
if [ "$EXPLICIT_CONFIG" = 1 ] || [ "$EXPLICIT_PORTS" = 1 ]; then APPLY_CONFIG=1; fi

plan() {
  step "برنامه نصب / Install plan"
  say "محیط / environment : $([ "$IS_ALTARE" = 1 ] && echo 'Altare proot sandbox' || echo 'Ubuntu server') (systemd: $HAS_SYSTEMD)"
  say "مسیر نصب / dir     : $INSTALL_DIR"
  say "نسخه / version     : ${VERSION:-latest from GitHub}"
  if [ "$PRESERVED_ENV" = 1 ]; then
    say "اجرای دوباره / rerun: env قبلی حفظ می‌شود (دامنه‌ها/پورت‌ها) مگر با فلگ صریح / existing env preserved unless explicit flags are given"
  fi
  say "دامنه پنل / panel domain : ${PANEL_DOMAIN:-<not set yet — set later with --panel-domain>}"
  say "دامنه front / front domain: ${FRONT_DOMAIN:-<not set>} (client port $FRONT_PORT)"
  say "  nginx front block: 127.0.0.1:18081 (generated routes + 404, no panel)"
  say "هاست مستقیم / direct host: ${DIRECT_HOST:-<unknown — pass --direct-host <server IP>>}"
  say "cloudflared        : token file $CLOUDFLARED_TOKEN_FILE"
  say "  ingress guidance : public hostname ${FRONT_DOMAIN:-<front-domain>} -> http://127.0.0.1:18081 (see CLOUDFLARED.md after install)"
  say "پورت‌ها / ports    : ${PORTS[*]}"
  say "  پنل+WS / panel   : TCP $P1 -> 127.0.0.1:$PANEL_PORT"
  say "  WireGuard        : UDP $WG_PORT    AmneziaWG: $([ "$AWG_ENABLED" = 1 ] && echo "UDP $AWG_PORT" || echo "off (needs another allocation)")"
  if [ -n "$MTPROTO_PORT" ]; then say "  MTProto          : TCP $MTPROTO_PORT (nginx stream SNI)";
  else say "  MTProto          : off (needs a 2nd allocation)"; fi
  if [ -n "$SS_PORT" ]; then say "  Shadowsocks      : TCP $SS_PORT direct + WS";
  else say "  Shadowsocks      : WS only (needs a 3rd allocation for direct)"; fi
  if [ -n "$SUDOKU_PORT" ]; then say "  Sudoku           : TCP $SUDOKU_PORT";
  else say "  Sudoku           : off (needs a 4th allocation)"; fi
  say "  Hysteria2        : UDP $HY2_PORT — core on, links gated until phone test / هسته روشن، لینک تا تست گوشی مخفی"
  say "مدیر / admin user  : $ADMIN_USER (password generated on server, shown once)"
  say "مراحل / steps      : apt deps -> release+SHA256 -> panel/scripts/agent -> cores -> config/admin -> nginx (panel + front 18081) -> watcher supervision/agent/cloudflared -> API settings/inbounds -> health check"
}

plan
if [ "$DRY_RUN" = 1 ]; then
  say ""
  say "dry-run: هیچ تغییری داده نشد / no changes were made."
  exit 0
fi

[ "$(id -u)" = 0 ] || die "با root اجرا کنید / run as root"
command -v apt-get >/dev/null 2>&1 || die "فقط Ubuntu/Debian / Ubuntu/Debian only"
export DEBIAN_FRONTEND=noninteractive

# ---------- prerequisites / پیش‌نیازها ----------
step "نصب پیش‌نیازها / Installing prerequisites"
apt-get update -qq
apt-get install -y -qq curl ca-certificates nginx libnginx-mod-stream \
  python3 openssl iproute2 procps libarchive-tools unzip >/dev/null
say "پیش‌نیازها آماده / prerequisites ok"

# ---------- download release / دانلود نسخه ----------
step "دانلود آذرخش / Downloading AZARAKHSH"
if [ -z "$VERSION" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"].lstrip("v"))')"
fi
[ -n "$VERSION" ] || die "نسخه پیدا نشد / could not resolve latest version"
say "نسخه / version: $VERSION"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
BASE="https://github.com/$REPO/releases/download/v$VERSION"
curl -fsSL -o "$TMP/azarakhsh.tar.gz" "$BASE/azarakhsh-v$VERSION.tar.gz"
curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$TMP" && sed "s|azarakhsh-v$VERSION.tar.gz|azarakhsh.tar.gz|" SHA256SUMS \
  | grep azarakhsh.tar.gz | sha256sum -c -) \
  || die "چک‌سام درست نیست / SHA256 mismatch — aborting"
# scripts/ + agent/ ship in the source archive of the same tag
# (the release tarball carries app/ only).
curl -fsSL -o "$TMP/source.tar.gz" \
  "https://github.com/$REPO/archive/refs/tags/v$VERSION.tar.gz"

mkdir -p "$INSTALL_DIR"/{app,data/backups,logs,tls,cores,scripts,agent}
# bsdtar: GNU tar cannot extract nested archives inside Altare proot.
bsdtar -xzf "$TMP/azarakhsh.tar.gz" -C "$INSTALL_DIR"
bsdtar -xzf "$TMP/source.tar.gz" -C "$TMP"
SRC="$(find "$TMP" -maxdepth 1 -type d -name 'Azarakhsh-*' | head -n1)"
[ -n "$SRC" ] || die "سورس پیدا نشد / source archive layout unexpected"
cp -a "$SRC/scripts/." "$INSTALL_DIR/scripts/"
cp -a "$SRC/agent/vireon_agent.py" "$INSTALL_DIR/agent/"
chmod +x "$INSTALL_DIR/app/vireon" "$INSTALL_DIR"/scripts/*.sh 2>/dev/null || true
"$INSTALL_DIR/app/vireon" --version || true

# ---------- cores / هسته‌ها ----------
step "نصب هسته‌ها / Installing cores (pinned + SHA256)"
cd "$INSTALL_DIR"
bash scripts/install_singbox.sh     cores/sing-box     || die "sing-box نصب نشد / sing-box install failed"
bash scripts/install_telemt.sh      cores/telemt       || die "telemt نصب نشد / telemt install failed"
bash scripts/install_xray.sh        cores/xray         || die "xray نصب نشد / xray install failed"
bash scripts/install_sudoku.sh      cores/sudoku       || die "sudoku نصب نشد / sudoku install failed"
bash scripts/install_v2ray_plugin.sh cores/v2ray-plugin || die "v2ray-plugin نصب نشد / v2ray-plugin install failed"

# ---------- config + admin / کانفیگ و مدیر ----------
step "ساخت کانفیگ و مدیر / Config + admin"
# Preserve an existing config.toml on re-run (panel port and any
# operator edits); only a fresh install or an explicit
# --panel-port rewrites it.
WRITE_CONFIG=1
if [ -f "$INSTALL_DIR/config.toml" ] && [ -z "$PANEL_PORT_IN" ]; then
  WRITE_CONFIG=0
  say "config.toml قبلی حفظ شد / preserving existing config.toml"
fi
if [ "$WRITE_CONFIG" = 1 ]; then
cat > "$INSTALL_DIR/config.toml" <<EOF
[panel]
bind = "127.0.0.1"
port = $PANEL_PORT
frontend_dir = "$INSTALL_DIR/app/frontend"

[database]
path = "$INSTALL_DIR/data/vireon.db"

[paths]
data_dir = "$INSTALL_DIR/data"
backup_dir = "$INSTALL_DIR/data/backups"
log_dir = "$INSTALL_DIR/logs"
secret_file = "$INSTALL_DIR/data/secret.key"
EOF
fi
FRESH=0
[ -f "$INSTALL_DIR/data/vireon.db" ] || FRESH=1
# Fresh DB or explicit domain/port flags apply API config; a bare
# re-run preserves panel settings/protocol hosts+ports as-is.
if [ "$FRESH" = 1 ]; then APPLY_CONFIG=1; fi
if [ ! -f "$INSTALL_DIR/data/secret.key" ]; then
  openssl rand -hex 32 > "$INSTALL_DIR/data/secret.key"
  chmod 600 "$INSTALL_DIR/data/secret.key"
fi
"$INSTALL_DIR/app/vireon" migrate --config "$INSTALL_DIR/config.toml"
NEW_PASSWORD=""
if [ "$FRESH" = 1 ] || [ ! -f "$INSTALL_DIR/admin-password.txt" ]; then
  if [ ! -f "$INSTALL_DIR/admin-password.txt" ]; then
    openssl rand -base64 18 | tr -d '\n' > "$INSTALL_DIR/admin-password.txt"
    chmod 600 "$INSTALL_DIR/admin-password.txt"
    NEW_PASSWORD=1
  fi
  VIREON_ADMIN_PASSWORD="$(cat "$INSTALL_DIR/admin-password.txt")" \
    "$INSTALL_DIR/app/vireon" create-admin \
      --config "$INSTALL_DIR/config.toml" --username "$ADMIN_USER" || true
fi

# ---------- env / watcher / cores launcher ----------
step "ساخت اجراکننده‌ها / Writing launchers (env, watcher, run-cores, start)"
ALLOC_CSV="$(IFS=,; echo "${PORTS[*]}")"
# Preserve operator-added exports from the previous env.sh
# (known keys are rewritten from resolved/preserved values).
CUSTOM_ENV=""
if [ -f "$INSTALL_DIR/env.sh" ]; then
  CUSTOM_ENV="$(grep '^export ' "$INSTALL_DIR/env.sh" | grep -vE '^export (VIREON_PANEL_URL|VIREON_PANEL_USERNAME|VIREON_PANEL_PASSWORD_FILE|VIREON_PANEL_DOMAIN|VIREON_FRONT_DOMAIN|VIREON_FRONT_PORT|VIREON_DIRECT_HOST|VIREON_CLOUDFLARED_TOKEN_FILE|VIREON_ALLOCATED_PORTS|ALLOCATED_PORTS|VIREON_SINGBOX_BIN|VIREON_SINGBOX_CONFIG|VIREON_XRAY_BIN|VIREON_XRAY_CONFIG|VIREON_MTPROTO_CONFIG|VIREON_MTPROTO_DIRECT_CONFIG|VIREON_AWG_CONFIG|VIREON_SUDOKU_CONFIG|VIREON_NGINX_ROUTES_FILE|VIREON_SS_WS_BRIDGES|VIREON_V2RAY_PLUGIN|VIREON_NGINX_TEST_CMD|VIREON_NGINX_RELOAD_CMD)=' || true)"
fi
cat > "$INSTALL_DIR/env.sh" <<EOF
export VIREON_PANEL_URL=http://127.0.0.1:$PANEL_PORT
export VIREON_PANEL_USERNAME=$ADMIN_USER
export VIREON_PANEL_PASSWORD_FILE=$INSTALL_DIR/admin-password.txt
export VIREON_PANEL_DOMAIN=$PANEL_DOMAIN
export VIREON_FRONT_DOMAIN=$FRONT_DOMAIN
export VIREON_FRONT_PORT=$FRONT_PORT
export VIREON_DIRECT_HOST=$DIRECT_HOST
export VIREON_CLOUDFLARED_TOKEN_FILE=$CLOUDFLARED_TOKEN_FILE
export VIREON_ALLOCATED_PORTS=$ALLOC_CSV
export ALLOCATED_PORTS=$ALLOC_CSV
export VIREON_SINGBOX_BIN=$INSTALL_DIR/cores/sing-box
export VIREON_SINGBOX_CONFIG=$INSTALL_DIR/singbox.json
export VIREON_XRAY_BIN=$INSTALL_DIR/cores/xray
export VIREON_XRAY_CONFIG=$INSTALL_DIR/xray.json
export VIREON_MTPROTO_CONFIG=$INSTALL_DIR/telemt.toml
export VIREON_MTPROTO_DIRECT_CONFIG=$INSTALL_DIR/telemt-direct.toml
export VIREON_AWG_CONFIG=$INSTALL_DIR/awg0.conf
export VIREON_SUDOKU_CONFIG=$INSTALL_DIR/sudoku-server.json
export VIREON_NGINX_ROUTES_FILE=$INSTALL_DIR/nginx-routes.conf
export VIREON_SS_WS_BRIDGES=$INSTALL_DIR/ss-ws-bridges.json
export VIREON_V2RAY_PLUGIN=$INSTALL_DIR/cores/v2ray-plugin
export VIREON_NGINX_TEST_CMD="nginx -t -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR"
export VIREON_NGINX_RELOAD_CMD="nginx -s reload -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR"
EOF
if [ -n "$CUSTOM_ENV" ]; then
  { printf '# preserved operator exports from previous env.sh\n'
    printf '%s\n' "$CUSTOM_ENV"; } >> "$INSTALL_DIR/env.sh"
fi

cat > "$INSTALL_DIR/run-cloudflared.sh" <<EOF
#!/usr/bin/env bash
# Start the Cloudflare Tunnel when a token file exists. The
# tunnel's public hostname (front domain) must point at the
# dedicated nginx front block http://127.0.0.1:18081 in the
# Cloudflare dashboard — never at the panel. Token is passed
# via TUNNEL_TOKEN env, never printed and not in argv.
cd $INSTALL_DIR
. ./env.sh
TOKEN_FILE="\${VIREON_CLOUDFLARED_TOKEN_FILE:-$INSTALL_DIR/cloudflared.token}"
if [ ! -f "\$TOKEN_FILE" ]; then exit 0; fi
chmod 600 "\$TOKEN_FILE" 2>/dev/null || true
BIN=""
if [ -x "$INSTALL_DIR/cores/cloudflared" ]; then BIN="$INSTALL_DIR/cores/cloudflared";
elif command -v cloudflared >/dev/null 2>&1; then BIN="\$(command -v cloudflared)"; fi
if [ -z "\$BIN" ]; then
  echo "cloudflared token file exists but no cloudflared binary (put it at $INSTALL_DIR/cores/cloudflared); tunnel NOT started" >> logs/cloudflared.log
  exit 0
fi
if pgrep -f 'cloudflared tunnel' >/dev/null; then exit 0; fi
TUNNEL_TOKEN="\$(cat "\$TOKEN_FILE")" nohup "\$BIN" tunnel --no-autoupdate --protocol http2 run >> logs/cloudflared.log 2>&1 </dev/null &
echo cloudflared-started
EOF

cat > "$INSTALL_DIR/CLOUDFLARED.md" <<EOF
# Cloudflare Tunnel front (AZARAKHSH)

Front domain: ${FRONT_DOMAIN:-<set with --front-domain>}
Panel domain: ${PANEL_DOMAIN:-<set with --panel-domain>} (never tunnel this to the front block)

1. Cloudflare dashboard -> Zero Trust -> Networks -> Tunnels:
   create a tunnel, copy its token into
   $CLOUDFLARED_TOKEN_FILE (mode 600, never share it in chat).
2. Add public hostname ${FRONT_DOMAIN:-<front-domain>} with
   service http://127.0.0.1:18081
   That is the dedicated nginx front block: generated inbound
   routes only, everything else 404. The panel is NOT reachable
   through the front hostname.
3. Put the cloudflared binary at $INSTALL_DIR/cores/cloudflared
   (or on PATH). The installer/watcher starts it automatically
   when the token file exists:
   cloudflared tunnel --no-autoupdate --protocol http2 run
   (token via TUNNEL_TOKEN env from the token file).
4. Zone -> Network -> enable gRPC if you use grpc inbounds.
   Honest limit: grpc through a plain-http tunnel origin is
   conditional (cloudflared speaks h2 only to TLS origins);
   ws/httpupgrade/xhttp (packet-up) / SS-WS are the reliable
   tunnel transports. Verify with a real client download.
5. Direct protocols (WireGuard/AmneziaWG/Hysteria2/Sudoku/
   SS-direct/MTProto raw) do NOT ride the tunnel: they dial
   the direct host ${DIRECT_HOST:-<--direct-host server IP>}.
EOF
if [ -f "$CLOUDFLARED_TOKEN_FILE" ]; then
  chmod 600 "$CLOUDFLARED_TOKEN_FILE" 2>/dev/null || true
  if [ ! -x "$INSTALL_DIR/cores/cloudflared" ] && ! command -v cloudflared >/dev/null 2>&1; then
    warn "فایل توکن cloudflared هست ولی باینری نیست؛ تونل شروع نمی‌شود / cloudflared token file exists but no binary at $INSTALL_DIR/cores/cloudflared — tunnel will not start"
  fi
fi

cat > "$INSTALL_DIR/run-cores.sh" <<EOF
#!/usr/bin/env bash
cd $INSTALL_DIR
. ./env.sh
pkill -f 'cores/sing-box' 2>/dev/null; pkill -f 'cores/xray' 2>/dev/null
pkill -f 'cores/telemt' 2>/dev/null; pkill -f 'cores/sudoku' 2>/dev/null
pkill -f awg_proxy.py 2>/dev/null; pkill -f ss_ws_server.sh 2>/dev/null
pkill -f sync_ss_ws.py 2>/dev/null; pkill -f cores/v2ray-plugin 2>/dev/null
sleep 1
if [ -f singbox.json ]; then nohup ./cores/sing-box run -c singbox.json >> logs/singbox.log 2>&1 </dev/null & fi
if [ -f xray.json ]; then nohup ./cores/xray run -c xray.json >> logs/xray.log 2>&1 </dev/null & fi
if [ -f telemt.toml ]; then
  # sponsor instance: public MTProto port is owned by nginx stream;
  # telemt itself listens on loopback 10004.
  sed '0,/^port = [0-9]*/s//port = 10004/' telemt.toml > telemt-run.toml
  nohup ./cores/telemt telemt-run.toml >> logs/telemt.log 2>&1 </dev/null &
fi
if [ -f telemt-direct.toml ]; then nohup ./cores/telemt telemt-direct.toml >> logs/telemt-direct.log 2>&1 </dev/null & fi
if [ -f sudoku-server.json ]; then nohup ./cores/sudoku -c sudoku-server.json >> logs/sudoku.log 2>&1 </dev/null & fi
if [ -f awg0.conf ]; then
  VIREON_AWG_LISTEN=0.0.0.0:$(awk -F= '/^ListenPort/{gsub(/ /,"",$2);print $2;exit}' awg0.conf 2>/dev/null || echo $AWG_PORT) VIREON_WG_UPSTREAM=127.0.0.1:$(awk -F: '/^Endpoint/{gsub(/ /,"",$NF);print $NF;exit}' awg0.conf 2>/dev/null || echo $WG_PORT) \\
  VIREON_AWG_CONFIG=$INSTALL_DIR/awg0.conf \\
    nohup python3 scripts/awg_proxy.py >> logs/awg_proxy.log 2>&1 </dev/null &
fi
if [ -f ss-ws-bridges.json ]; then
  VIREON_SS_WS_BRIDGES=$INSTALL_DIR/ss-ws-bridges.json \
  VIREON_V2RAY_PLUGIN=$INSTALL_DIR/cores/v2ray-plugin \
    nohup python3 scripts/sync_ss_ws.py --launch >> logs/ss_ws.log 2>&1 </dev/null &
fi
sleep 1
fail=0
[ -f singbox.json ] && ! pgrep -f 'cores/sing-box' >/dev/null && fail=1
[ -f xray.json ] && ! pgrep -f 'cores/xray' >/dev/null && fail=1
[ -f telemt.toml ] && ! pgrep -f 'cores/telemt' >/dev/null && fail=1
[ -f sudoku-server.json ] && ! pgrep -f 'cores/sudoku' >/dev/null && fail=1
if [ "$fail" = 1 ]; then echo cores-FAILED >&2; exit 1; fi
echo cores-started
EOF

cat > "$INSTALL_DIR/watcher.sh" <<EOF
#!/usr/bin/env bash
cd $INSTALL_DIR
. ./env.sh
export VIREON_SINGBOX_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_XRAY_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_MTPROTO_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_MTPROTO_DIRECT_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_MTPROTO_STOP_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_MTPROTO_DIRECT_STOP_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_AWG_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_AWG_STOP_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_SUDOKU_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_SUDOKU_STOP_CMD="$INSTALL_DIR/run-cores.sh"
export VIREON_SS_WS_RESTART_CMD="$INSTALL_DIR/run-cores.sh"
# Supervision: sync scripts only restart a core when its config
# changes, so a core that dies with an unchanged config stayed
# dead until a manual restart. Every loop, any expected core
# (config file present) with no process is restarted via
# run-cores.sh, at most once per 90s so a crash-looping core
# (bad config) cannot thrash the box; the missing names are
# logged each time. cloudflared is restarted separately.
LAST_SUPERVISE_RESTART=0
core_missing() { # config-file, pgrep-pattern, name
  if [ -f "\$1" ] && ! pgrep -f "\$2" >/dev/null; then printf '%s ' "\$3"; fi
}
supervise_cores() {
  local missing="" now
  missing="\$missing\$(core_missing singbox.json 'cores/sing-box run' sing-box)"
  missing="\$missing\$(core_missing xray.json 'cores/xray run' xray)"
  missing="\$missing\$(core_missing telemt.toml 'cores/telemt telemt-run.toml' telemt)"
  missing="\$missing\$(core_missing telemt-direct.toml 'cores/telemt telemt-direct.toml' telemt-direct)"
  missing="\$missing\$(core_missing sudoku-server.json 'cores/sudoku -c' sudoku)"
  missing="\$missing\$(core_missing awg0.conf 'awg_proxy.py' awg-proxy)"
  if grep -q listen_port ss-ws-bridges.json 2>/dev/null \\
     && ! pgrep -f 'sync_ss_ws.py --launch' >/dev/null; then
    missing="\${missing}ss-ws-bridge "
  fi
  if [ -n "\$missing" ]; then
    now="\$(date +%s)"
    if [ \$((now - LAST_SUPERVISE_RESTART)) -ge 90 ]; then
      echo "watcher supervision: dead core(s): \$missing— restarting via run-cores.sh"
      LAST_SUPERVISE_RESTART="\$now"
      "$INSTALL_DIR/run-cores.sh" || true
    else
      echo "watcher supervision: dead core(s): \$missing— restart cooldown, retrying next loop"
    fi
  fi
  # Tunnel supervision (no-op without token file/binary).
  if [ -f "\${VIREON_CLOUDFLARED_TOKEN_FILE:-$INSTALL_DIR/cloudflared.token}" ] \\
     && ! pgrep -f 'cloudflared tunnel' >/dev/null; then
    "$INSTALL_DIR/run-cloudflared.sh" || true
  fi
}
while true; do
  python3 scripts/sync_inbounds.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_xray.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_mtproto.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_awg.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_sudoku.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_ss_ws.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_nginx_routes.py >> logs/sync.log 2>&1 || true
  supervise_cores >> logs/watcher.log 2>&1 || true
  sleep 30
done
EOF

cat > "$INSTALL_DIR/start.sh" <<EOF
#!/usr/bin/env bash
cd $INSTALL_DIR
$([ "$IS_ALTARE" = 1 ] && echo "pkill -f altare-sshd 2>/dev/null || true # free the primary port from Altare SSH")
. ./env.sh
if ! curl -sf http://127.0.0.1:$PANEL_PORT/healthz >/dev/null 2>&1; then
  nohup ./app/vireon serve --config $INSTALL_DIR/config.toml >> logs/vireon.log 2>&1 </dev/null &
  for i in \$(seq 1 30); do curl -sf http://127.0.0.1:$PANEL_PORT/healthz >/dev/null 2>&1 && break; sleep 1; done
fi
nginx -t -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR && \\
  (nginx -s reload -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR 2>/dev/null || \\
   nginx -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR)
if ! pgrep -f watcher.sh >/dev/null; then nohup $INSTALL_DIR/watcher.sh >> logs/watcher.log 2>&1 </dev/null & fi
if [ -f agent.token ] && ! pgrep -f vireon_agent.py >/dev/null; then
  VIREON_PANEL_URL=http://127.0.0.1:$PANEL_PORT \\
  VIREON_INGEST_TOKEN_FILE=$INSTALL_DIR/agent.token \\
  VIREON_CLASH_URL=http://127.0.0.1:9090 VIREON_POLL_SECONDS=20 \\
  VIREON_STATE_FILE=$INSTALL_DIR/agent-state.json \\
    nohup python3 $INSTALL_DIR/agent/vireon_agent.py >> logs/agent.log 2>&1 </dev/null &
fi
$INSTALL_DIR/run-cloudflared.sh || true
$INSTALL_DIR/run-cores.sh
echo start-done
EOF
chmod +x "$INSTALL_DIR"/{run-cores.sh,watcher.sh,start.sh,run-cloudflared.sh}

# ---------- nginx ----------
step "تنظیم nginx / Configuring nginx"
touch "$INSTALL_DIR/nginx-routes.conf"
STREAM_BLOCK=""
if [ -n "$MTPROTO_PORT" ]; then
  STREAM_BLOCK="
stream {
  map \$ssl_preread_server_name \$mtproto_upstream {
    www.google.com 127.0.0.1:10005;
    default 127.0.0.1:10004;
  }
  server {
    listen $MTPROTO_PORT;
    proxy_pass \$mtproto_upstream;
    ssl_preread on;
    proxy_buffer_size 64k;
    proxy_timeout 1h;
    proxy_connect_timeout 10s;
  }
}"
fi
cat > "$INSTALL_DIR/nginx.conf" <<EOF
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
worker_processes 2;
pid $INSTALL_DIR/logs/nginx.pid;
error_log $INSTALL_DIR/logs/nginx-error.log warn;
events { worker_connections 4096; }
http {
  access_log off;
  client_max_body_size 0;
  server {
    listen $P1 default_server;
    server_name ${PANEL_DOMAIN:-_};
    location / {
      proxy_pass http://127.0.0.1:$PANEL_PORT;
      proxy_http_version 1.1;
      proxy_set_header Upgrade \$http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-Host \$http_x_forwarded_host;
      proxy_set_header X-Real-IP \$remote_addr;
      proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto https;
      proxy_read_timeout 3600s;
      proxy_send_timeout 3600s;
    }
    include $INSTALL_DIR/nginx-routes.conf;
  }
  # Dedicated front block: the Cloudflare Tunnel / direct-front
  # origin. Generated inbound routes only; everything else 404.
  # The panel is never proxied on the front hostname, so a
  # tunnel public hostname for the front domain cannot expose
  # the panel/admin/API. Loopback only: cloudflared (or a local
  # TLS terminator) is the only way in.
  server {
    listen 127.0.0.1:18081;
    server_name ${FRONT_DOMAIN:-_};
    server_tokens off;
    client_max_body_size 0;
    include $INSTALL_DIR/nginx-routes.conf;
    location / {
      return 404;
    }
  }
}
$STREAM_BLOCK
EOF

# ---------- start panel, API setup ----------
step "راه‌اندازی پنل و تنظیمات / Starting panel + API setup"
"$INSTALL_DIR/start.sh" || true
for i in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:$PANEL_PORT/healthz" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "http://127.0.0.1:$PANEL_PORT/healthz" >/dev/null \
  || die "پنل بالا نیامد؛ لاگ: $INSTALL_DIR/logs/vireon.log / panel did not start"

INSTALL_DIR="$INSTALL_DIR" PANEL_PORT="$PANEL_PORT" ADMIN_USER="$ADMIN_USER" \
PANEL_DOMAIN="$PANEL_DOMAIN" FRONT_DOMAIN="$FRONT_DOMAIN" \
PANEL_OR_FRONT="$PANEL_OR_FRONT" FRONT_OR_PANEL="$FRONT_OR_PANEL" \
DIRECT_HOST="$DIRECT_HOST" FRONT_PORT="$FRONT_PORT" \
APPLY_CONFIG="$APPLY_CONFIG" ALLOC_CSV="$ALLOC_CSV" \
P1="$P1" WG_PORT="$WG_PORT" AWG_PORT="$AWG_PORT" MTPROTO_PORT="$MTPROTO_PORT" \
SS_PORT="$SS_PORT" SUDOKU_PORT="$SUDOKU_PORT" HY2_PORT="$HY2_PORT" AWG_ENABLED="$AWG_ENABLED" \
SERVER_IP="$SERVER_IP_NORM" \
python3 - <<'PY'
import http.cookiejar, json, os, urllib.request, urllib.error
base = f"http://127.0.0.1:{os.environ['PANEL_PORT']}"
root = os.environ["INSTALL_DIR"]
panel_host = os.environ["PANEL_OR_FRONT"]
front_host = os.environ["FRONT_OR_PANEL"]
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
csrf = ""
def req(method, path, body=None):
    r = urllib.request.Request(base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "x-csrf-token": csrf})
    try:
        with op.open(r, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]
pw = open(f"{root}/admin-password.txt").read().strip()
st, login = req("POST", "/api/auth/login",
                {"username": os.environ["ADMIN_USER"], "password": pw})
assert st == 200, f"login failed: {st}"
csrf = login.get("csrf_token", "")
def port(name):
    v = os.environ.get(name, "")
    return int(v) if v else None
# Split hosts: panel domain (panel UI), front domain (domain
# inbound links/SNI/Host, entry_domain fallback), direct host
# (UDP/raw protocols). Direct protocols must dial the host IP /
# own domain: the go.altare HTTPS-proxy domain does not forward
# UDP or allocated raw ports, so links on it never ping. The
# installer shell already asserted direct host / SERVER_IP is
# not a proxied go.altare domain.
import ipaddress
direct_host = os.environ.get("DIRECT_HOST", "").strip()
# No direct host => leave empty; panel/proxy domain links never reach UDP/raw ports.
try:
    ipaddress.ip_address(direct_host)
    direct_ip = direct_host
except ValueError:
    direct_ip = ""
front_port = int(os.environ.get("FRONT_PORT") or 443)
apply_config = os.environ.get("APPLY_CONFIG") == "1"
if not apply_config:
    # Bare re-run (upgrade): preserve existing panel settings and
    # protocol hosts/ports/enabled exactly as the admin left
    # them. Only missing inbounds/user/token are ensured below.
    print("preserving existing settings/protocols (bare re-run)")
ports = {"vless": front_port, "vmess": front_port, "trojan": front_port,
         "shadowsocks": port("SS_PORT") or 443, "hysteria2": port("HY2_PORT"),
         "wireguard": port("WG_PORT"), "mtproto": port("MTPROTO_PORT") or 443,
         "sudoku": port("SUDOKU_PORT") or 443}
settings = {"host": panel_host, "allocated_ports": os.environ["ALLOC_CSV"],
            "entry_domain": front_host, "entry_port": front_port,
            "ports": ports}
settings["entry_public_ip"] = direct_ip  # clear stale IP too
if apply_config:
    print("settings", req("PUT", "/api/settings", settings)[0])
for proto, body in [
    ("wireguard", {"enabled": True, "port": port("WG_PORT"),
                   "awg_enabled": os.environ.get("AWG_ENABLED") == "1", "awg_port": port("AWG_PORT"), "host": direct_host}),
    ("mtproto", {"enabled": bool(port("MTPROTO_PORT")),
                 "port": port("MTPROTO_PORT") or 443, "host": direct_host}),
    ("shadowsocks", {"enabled": True, "port": port("SS_PORT") or 443, "host": direct_host}),
    # Sudoku core+whitelist run; links withheld until verified.
    ("sudoku", {"enabled": bool(port("SUDOKU_PORT")),
                "port": port("SUDOKU_PORT") or 443, "host": direct_host}),
    # Hysteria2 core ENABLED (UDP on primary port) but unverified:
    # enabled=False emitted no inbound/meta at all, so there was
    # nothing to phone-test. Links stay gated by hysteria2_verified.
    # SNI = panel domain (cert name); dial host stays the IP.
    ("hysteria2", {"enabled": True, "port": port("HY2_PORT"),
                   "host": direct_host, "sni": panel_host, "insecure": True,
                   "cert_path": f"{root}/tls/hysteria2-cert.pem",
                   "key_path": f"{root}/tls/hysteria2-key.pem"}),
    # No port here: PUT port=443 rewrote the seeded vless/vmess/
    # trojan inbounds onto one colliding tcp/443 (sync validation
    # then froze sing-box). Domain WS inbounds carry the traffic.
    ("vless", {"enabled": True, "host": front_host}),
    ("vmess", {"enabled": True, "host": front_host}),
    ("trojan", {"enabled": True, "host": front_host}),
]:
    if apply_config:
        print(proto, req("PUT", f"/api/protocols/{proto}", body)[0])
# API list shape is {"items": [...]} — reading "inbounds"/bare list
# made every installer re-run create duplicate ws/ws2/ws3 inbounds.
st, inb = req("GET", "/api/inbounds")
items = inb.get("items", []) if isinstance(inb, dict) else inb
if not isinstance(items, list):
    items = []
have = {(i.get("protocol"), i.get("transport")) for i in items}
for proto, transport in [("vless", "ws"), ("vmess", "ws"), ("trojan", "ws"),
                         ("vless", "xhttp"), ("shadowsocks", "ws")]:
    if (proto, transport) not in have:
        print("inbound", proto, transport, req("POST", "/api/inbounds",
            {"mode": "domain", "protocol": proto, "transport": transport,
             "security": "tls", "enabled": True})[0])
if port("SS_PORT") and ("shadowsocks", "tcp") not in have:
    print("inbound ss direct", req("POST", "/api/inbounds",
        {"mode": "direct", "protocol": "shadowsocks", "transport": "tcp",
         "security": "none", "port": port("SS_PORT"), "host": direct_host,
         "enabled": True})[0])
# Disable seeded legacy direct vless/vmess/trojan inbounds
# (<proto>-in, no domain mode): unreachable on Altare allocations
# and, after the old port=443 PUTs, colliding duplicates that
# froze sync. SS direct is the bridge upstream: keep + fix host.
st, inb = req("GET", "/api/inbounds")
items = inb.get("items", []) if isinstance(inb, dict) else []
for i in items if isinstance(items, list) else []:
    extra = i.get("extra") or {}
    if (i.get("enabled") and i.get("protocol") in ("vless", "vmess", "trojan")
            and str(i.get("tag", "")).endswith("-in")
            and extra.get("mode") not in ("domain", "ip")):
        print("disable seeded", i.get("tag"),
              req("PUT", f"/api/inbounds/{i['id']}", {"enabled": False})[0])
    if (apply_config and i.get("protocol") == "shadowsocks"
            and i.get("transport") == "tcp"
            and direct_ip and i.get("host") != direct_ip):
        # Host only: never flip enabled here — a deliberately
        # disabled SS-direct next to SS-WS must stay disabled.
        print("ss direct host", req("PUT", f"/api/inbounds/{i['id']}",
              {"host": direct_ip})[0])
# First panel user with ALL protocols: the create default excludes
# sudoku/hysteria2, which left the Sudoku whitelist empty (sidecar
# stopped) and Hy2 with no auth users. Existing user: union-enable.
ALL_PROTOS = ["vless", "vmess", "trojan", "shadowsocks", "hysteria2",
              "wireguard", "mtproto", "sudoku"]
st, users = req("GET", "/api/users")
uitems = users.get("items", []) if isinstance(users, dict) else users
existing = next((u for u in uitems if isinstance(u, dict)
                 and u.get("username") == os.environ["ADMIN_USER"]), None) \
    if isinstance(uitems, list) else None
if existing is None:
    print("user", req("POST", "/api/users",
        {"username": os.environ["ADMIN_USER"], "duration_days": 365,
         "volume_gb": 0, "protocols": ALL_PROTOS})[0])
else:
    st, detail = req("GET", f"/api/users/{existing['id']}")
    have_p = {r.get("protocol") for r in detail.get("protocols", [])
              if isinstance(r, dict) and r.get("enabled")} \
        if isinstance(detail, dict) else set()
    if not set(ALL_PROTOS) <= have_p:
        print("user protocols", req("PUT", f"/api/users/{existing['id']}",
              {"protocols": sorted(set(ALL_PROTOS) | have_p)})[0])
# Telemetry agent token: rotate ALWAYS. A stale token file (restored
# DB / previous install) was kept forever and the agent 401-looped;
# the final start.sh below restarts the agent with the fresh token.
st, tok = req("POST", "/api/telemetry/token/rotate", {})
token = tok.get("token") if isinstance(tok, dict) else None
if token:
    fd = os.open(f"{root}/agent.token", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, token.encode()); os.close(fd)
    print("agent token saved")
print("api setup done")
PY

# restart everything once so watcher/agent/cores pick up fresh state
pkill -f vireon_agent.py 2>/dev/null || true
"$INSTALL_DIR/start.sh" || true
sleep 3

# ---------- persistence / ماندگاری ----------
STARTUP_CMD=""
if [ "$IS_ALTARE" = 1 ]; then
  STARTUP_CMD="(sleep 20;./.sandbox/proot -0 -r /home/container/rootfs -b /dev -b /proc -b /sys -w /root /usr/bin/env -i HOME=/root USER=root LOGNAME=root TERM=xterm-256color LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin SERVER_PORT=$P1 SERVER_IP=${SERVER_IP:-} /bin/bash -lc '$INSTALL_DIR/start.sh; sleep infinity') &./.sandbox/start.sh"
  printf '%s\n' "$STARTUP_CMD" > /root/azarakhsh-startup-command.txt
elif [ "$HAS_SYSTEMD" = 1 ]; then
  step "ساخت سرویس systemd / Installing systemd units"
  cat > /etc/systemd/system/azarakhsh.service <<EOF
[Unit]
Description=AZARAKHSH panel + cores
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$INSTALL_DIR/start.sh
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable azarakhsh.service >/dev/null 2>&1 || true
fi

# ---------- health + summary ----------
step "بررسی سلامت / Health check"
curl -fsS "http://127.0.0.1:$PANEL_PORT/healthz" && say "پنل سالم / panel healthy"
ss -tulnp 2>/dev/null | grep -E ":($(echo "$ALLOC_CSV" | tr ',' '|')|$PANEL_PORT)\b" || true

step "تمام شد / Done — AZARAKHSH $VERSION"
if [ -n "$PANEL_DOMAIN" ]; then
  say "آدرس پنل / panel URL : https://$PANEL_DOMAIN"
else
  say "آدرس پنل / panel URL : https://<دامنه شما>.go.altare.global"
  say "  در Altare ← Domains یک دامنه HTTPS بسازید و به پورت $P1 وصل کنید،"
  say "  بعد دوباره با --panel-domain همان دامنه اجرا کنید تا لینک‌ها درست شوند."
  say "  Create an HTTPS domain in Altare > Domains -> port $P1, then re-run with --panel-domain."
fi
say "دامنه front / front domain: ${FRONT_DOMAIN:-<not set>} (port $FRONT_PORT, nginx 127.0.0.1:18081 routes+404)"
say "هاست مستقیم / direct host: ${DIRECT_HOST:-<unknown — re-run with --direct-host <server IP>>}"
if [ -n "$FRONT_DOMAIN" ]; then
  say "Cloudflare Tunnel: public hostname $FRONT_DOMAIN -> http://127.0.0.1:18081"
  say "  token file: $CLOUDFLARED_TOKEN_FILE ; binary: $INSTALL_DIR/cores/cloudflared (or PATH)"
  say "  راهنما / guidance: $INSTALL_DIR/CLOUDFLARED.md"
  if [ -f "$CLOUDFLARED_TOKEN_FILE" ]; then
    if [ -x "$INSTALL_DIR/cores/cloudflared" ] || command -v cloudflared >/dev/null 2>&1; then
      say "  cloudflared: token + binary present, watcher/start keeps it running"
    else
      say "  cloudflared: token present but binary missing — tunnel NOT started"
    fi
  else
    say "  cloudflared: no token file yet — tunnel not started (see CLOUDFLARED.md)"
  fi
fi
say "نام کاربری / username : $ADMIN_USER"
if [ -n "$NEW_PASSWORD" ]; then
  say "رمز عبور / password   : $(cat "$INSTALL_DIR/admin-password.txt")"
  say "  (فقط همین یک بار چاپ شد؛ در $INSTALL_DIR/admin-password.txt با دسترسی 600 ذخیره است)"
else
  say "رمز عبور / password   : قبلی حفظ شد (در $INSTALL_DIR/admin-password.txt)"
fi
say "پورت‌ها / ports       : ${PORTS[*]}"
if [ "$IS_ALTARE" = 1 ]; then
  say ""
  say "قدم آخر ماندگاری (فقط یک بار): در Altare ← Settings ← Startup Command"
  say "این خط را پیست کنید تا بعد از هر ری‌استارت همه‌چیز خودش بالا بیاید:"
  say "Final persistence step (once): paste this as the Altare Startup Command:"
  say ""
  say "$STARTUP_CMD"
  say ""
  say "(در /root/azarakhsh-startup-command.txt هم ذخیره شد)"
fi
say "Hysteria2/Sudoku: هسته روشن، لینک تا تست واقعی گوشی و تأیید در پنل مخفی / cores on, links gated until phone test + verify in panel."
