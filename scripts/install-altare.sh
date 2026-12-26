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
#   --domain panel.example.go.altare.global   public HTTPS domain
#   --ports 27623,27629,27635,27636           allocated ports (first = primary)
#   --admin-user arshia                       first admin username
#   --version 0.5.2                           pin a release (default: latest)
#   --install-dir /opt/vireon-test            install directory
#   --dry-run                                 print the plan, change nothing
#
# Idempotent: re-running upgrades the panel/scripts and re-applies
# settings; it never wipes the database, secret or admin password.
# Hysteria2 stays gated OFF until a real phone test passes.
# No OpenVPN. No hardcoded secrets: admin password and agent token
# are generated on the server and stored mode 600.
set -euo pipefail

REPO="arshia8058/Azarakhsh"
DRY_RUN=0
DOMAIN="${AZARAKHSH_DOMAIN:-}"
PORTS_CSV="${AZARAKHSH_PORTS:-}"
ADMIN_USER="${AZARAKHSH_ADMIN_USER:-arshia}"
VERSION="${AZARAKHSH_VERSION:-}"
INSTALL_DIR="${AZARAKHSH_INSTALL_DIR:-}"
PANEL_PORT="${AZARAKHSH_PANEL_PORT:-18080}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --ports) PORTS_CSV="$2"; shift 2 ;;
    --admin-user) ADMIN_USER="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
warn() { printf '!! %s\n' "$*" >&2; }
die()  { printf 'خطا / ERROR: %s\n' "$*" >&2; exit 1; }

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

# ---------- ports / پورت‌ها ----------
# Priority: --ports > AZARAKHSH_PORTS > SERVER_PORT (+ALLOCATED_PORTS) > defaults.
if [ -z "$PORTS_CSV" ] && [ -n "${ALLOCATED_PORTS:-}" ]; then
  PORTS_CSV="$ALLOCATED_PORTS"
fi
if [ -z "$PORTS_CSV" ]; then
  if [ -n "${SERVER_PORT:-}" ]; then PORTS_CSV="$SERVER_PORT";
  elif [ "$IS_ALTARE" = 1 ]; then PORTS_CSV="27623";
  else PORTS_CSV="443,8443,8444,8445"; fi
fi
# Ensure primary (SERVER_PORT) is first when known.
if [ -n "${SERVER_PORT:-}" ]; then
  case ",$PORTS_CSV," in
    *",$SERVER_PORT,"*) ;;
    *) PORTS_CSV="$SERVER_PORT,$PORTS_CSV" ;;
  esac
fi
IFS=',' read -r -a PORTS <<< "$PORTS_CSV"
for p in "${PORTS[@]}"; do
  case "$p" in ''|*[!0-9]*) die "پورت نامعتبر / invalid port: $p" ;; esac
done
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
HOST_FOR_LINKS="${DOMAIN:-${SERVER_IP:-panel.example.go.altare.global}}"

plan() {
  step "برنامه نصب / Install plan"
  say "محیط / environment : $([ "$IS_ALTARE" = 1 ] && echo 'Altare proot sandbox' || echo 'Ubuntu server') (systemd: $HAS_SYSTEMD)"
  say "مسیر نصب / dir     : $INSTALL_DIR"
  say "نسخه / version     : ${VERSION:-latest from GitHub}"
  say "دامنه / domain     : ${DOMAIN:-<not set yet — placeholder, set later with --domain>}"
  say "پورت‌ها / ports    : ${PORTS[*]}"
  say "  پنل+WS / panel   : TCP $P1 -> 127.0.0.1:$PANEL_PORT"
  say "  WireGuard        : UDP $WG_PORT    AmneziaWG: $([ "$AWG_ENABLED" = 1 ] && echo "UDP $AWG_PORT" || echo "off (needs another allocation)")"
  if [ -n "$MTPROTO_PORT" ]; then say "  MTProto          : TCP $MTPROTO_PORT (nginx stream SNI)";
  else say "  MTProto          : off (needs a 2nd allocation)"; fi
  if [ -n "$SS_PORT" ]; then say "  Shadowsocks      : TCP $SS_PORT direct + WS";
  else say "  Shadowsocks      : WS only (needs a 3rd allocation for direct)"; fi
  if [ -n "$SUDOKU_PORT" ]; then say "  Sudoku           : TCP $SUDOKU_PORT";
  else say "  Sudoku           : off (needs a 4th allocation)"; fi
  say "  Hysteria2        : UDP $HY2_PORT — gated OFF until phone test / خاموش تا تست گوشی"
  say "مدیر / admin user  : $ADMIN_USER (password generated on server, shown once)"
  say "مراحل / steps      : apt deps -> release+SHA256 -> panel/scripts/agent -> cores -> config/admin -> nginx -> watcher/agent -> API settings/inbounds -> health check"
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
bash scripts/install_singbox.sh     cores/sing-box     || warn "sing-box نصب نشد / failed"
bash scripts/install_telemt.sh      cores/telemt       || warn "telemt نصب نشد / failed"
bash scripts/install_xray.sh        cores/xray         || warn "xray نصب نشد / failed"
bash scripts/install_sudoku.sh      cores/sudoku       || warn "sudoku نصب نشد / failed"
bash scripts/install_v2ray_plugin.sh cores/v2ray-plugin || warn "v2ray-plugin نصب نشد / failed"

# ---------- config + admin / کانفیگ و مدیر ----------
step "ساخت کانفیگ و مدیر / Config + admin"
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
FRESH=0
[ -f "$INSTALL_DIR/data/vireon.db" ] || FRESH=1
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
cat > "$INSTALL_DIR/env.sh" <<EOF
export VIREON_PANEL_URL=http://127.0.0.1:$PANEL_PORT
export VIREON_PANEL_USERNAME=$ADMIN_USER
export VIREON_PANEL_PASSWORD_FILE=$INSTALL_DIR/admin-password.txt
export VIREON_FRONT_DOMAIN=${DOMAIN:-}
export VIREON_FRONT_PORT=443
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
export VIREON_NGINX_TEST_CMD="nginx -t -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR"
export VIREON_NGINX_RELOAD_CMD="nginx -s reload -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR"
EOF

cat > "$INSTALL_DIR/run-cores.sh" <<EOF
#!/usr/bin/env bash
cd $INSTALL_DIR
. ./env.sh
pkill -f 'cores/sing-box' 2>/dev/null; pkill -f 'cores/xray' 2>/dev/null
pkill -f 'cores/telemt' 2>/dev/null; pkill -f 'cores/sudoku' 2>/dev/null
pkill -f awg_proxy.py 2>/dev/null; pkill -f ss_ws_server.sh 2>/dev/null
sleep 1
[ -f singbox.json ] && nohup ./cores/sing-box run -c singbox.json >> logs/singbox.log 2>&1 &
[ -f xray.json ] && nohup ./cores/xray run -c xray.json >> logs/xray.log 2>&1 &
if [ -f telemt.toml ]; then
  # sponsor instance: public MTProto port is owned by nginx stream;
  # telemt itself listens on loopback 10004.
  sed 's/^port = ${MTPROTO_PORT:-10004}/port = 10004/' telemt.toml > telemt-run.toml
  nohup ./cores/telemt telemt-run.toml >> logs/telemt.log 2>&1 &
fi
[ -f telemt-direct.toml ] && nohup ./cores/telemt telemt-direct.toml >> logs/telemt-direct.log 2>&1 &
[ -f sudoku-server.json ] && nohup ./cores/sudoku -c sudoku-server.json >> logs/sudoku.log 2>&1 &
if [ -f awg0.conf ]; then
  VIREON_AWG_LISTEN=0.0.0.0:$AWG_PORT VIREON_WG_UPSTREAM=127.0.0.1:$WG_PORT \\
  VIREON_AWG_CONFIG=$INSTALL_DIR/awg0.conf \\
    nohup python3 scripts/awg_proxy.py >> logs/awg_proxy.log 2>&1 &
fi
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
while true; do
  python3 scripts/sync_inbounds.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_xray.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_mtproto.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_awg.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_sudoku.py >> logs/sync.log 2>&1 || true
  python3 scripts/sync_nginx_routes.py >> logs/sync.log 2>&1 || true
  sleep 30
done
EOF

cat > "$INSTALL_DIR/start.sh" <<EOF
#!/usr/bin/env bash
cd $INSTALL_DIR
$([ "$IS_ALTARE" = 1 ] && echo "pkill -f altare-sshd 2>/dev/null || true # free the primary port from Altare SSH")
. ./env.sh
if ! curl -sf http://127.0.0.1:$PANEL_PORT/healthz >/dev/null 2>&1; then
  nohup ./app/vireon serve --config $INSTALL_DIR/config.toml >> logs/vireon.log 2>&1 &
  for i in \$(seq 1 30); do curl -sf http://127.0.0.1:$PANEL_PORT/healthz >/dev/null 2>&1 && break; sleep 1; done
fi
nginx -t -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR && \\
  (nginx -s reload -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR 2>/dev/null || \\
   nginx -c $INSTALL_DIR/nginx.conf -p $INSTALL_DIR)
pgrep -f watcher.sh >/dev/null || nohup $INSTALL_DIR/watcher.sh >> logs/watcher.log 2>&1 &
if [ -f agent.token ] && ! pgrep -f vireon_agent.py >/dev/null; then
  VIREON_PANEL_URL=http://127.0.0.1:$PANEL_PORT \\
  VIREON_INGEST_TOKEN_FILE=$INSTALL_DIR/agent.token \\
  VIREON_CLASH_URL=http://127.0.0.1:9090 VIREON_POLL_SECONDS=20 \\
  VIREON_STATE_FILE=$INSTALL_DIR/agent-state.json \\
    nohup python3 $INSTALL_DIR/agent/vireon_agent.py >> logs/agent.log 2>&1 &
fi
$INSTALL_DIR/run-cores.sh
echo start-done
EOF
chmod +x "$INSTALL_DIR"/{run-cores.sh,watcher.sh,start.sh}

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
    server_name _;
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
DOMAIN="$DOMAIN" HOST_FOR_LINKS="$HOST_FOR_LINKS" ALLOC_CSV="$ALLOC_CSV" \
P1="$P1" WG_PORT="$WG_PORT" AWG_PORT="$AWG_PORT" MTPROTO_PORT="$MTPROTO_PORT" \
SS_PORT="$SS_PORT" SUDOKU_PORT="$SUDOKU_PORT" HY2_PORT="$HY2_PORT" AWG_ENABLED="$AWG_ENABLED" \
python3 - <<'PY'
import http.cookiejar, json, os, urllib.request, urllib.error
base = f"http://127.0.0.1:{os.environ['PANEL_PORT']}"
root = os.environ["INSTALL_DIR"]; host = os.environ["HOST_FOR_LINKS"]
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
ports = {"vless": 443, "vmess": 443, "trojan": 443,
         "shadowsocks": port("SS_PORT") or 443, "hysteria2": port("HY2_PORT"),
         "wireguard": port("WG_PORT"), "mtproto": port("MTPROTO_PORT") or 443,
         "sudoku": port("SUDOKU_PORT") or 443}
print("settings", req("PUT", "/api/settings", {
    "host": host, "allocated_ports": os.environ["ALLOC_CSV"],
    "entry_domain": host, "entry_port": 443, "ports": ports})[0])
for proto, body in [
    ("wireguard", {"enabled": True, "port": port("WG_PORT"),
                   "awg_enabled": os.environ.get("AWG_ENABLED") == "1", "awg_port": port("AWG_PORT"), "host": host}),
    ("mtproto", {"enabled": bool(port("MTPROTO_PORT")),
                 "port": port("MTPROTO_PORT") or 443, "host": host}),
    ("shadowsocks", {"enabled": True, "port": port("SS_PORT") or 443, "host": host}),
    ("sudoku", {"enabled": bool(port("SUDOKU_PORT")),
                "port": port("SUDOKU_PORT") or 443, "host": host}),
    # Hysteria2 gated OFF until a real phone test passes.
    ("hysteria2", {"enabled": False, "port": port("HY2_PORT"), "host": host}),
    ("vless", {"enabled": True, "port": 443, "host": host}),
    ("vmess", {"enabled": True, "port": 443, "host": host}),
    ("trojan", {"enabled": True, "port": 443, "host": host}),
]:
    print(proto, req("PUT", f"/api/protocols/{proto}", body)[0])
st, inb = req("GET", "/api/inbounds")
items = inb.get("inbounds", inb) if isinstance(inb, dict) else inb
have = {(i.get("protocol"), i.get("transport")) for i in items} \
    if isinstance(items, list) else set()
for proto, transport in [("vless", "ws"), ("vmess", "ws"), ("trojan", "ws"),
                         ("vless", "xhttp"), ("shadowsocks", "ws")]:
    if (proto, transport) not in have:
        print("inbound", proto, transport, req("POST", "/api/inbounds",
            {"mode": "domain", "protocol": proto, "transport": transport,
             "security": "tls", "enabled": True})[0])
if port("SS_PORT") and ("shadowsocks", "tcp") not in have:
    print("inbound ss direct", req("POST", "/api/inbounds",
        {"mode": "direct", "protocol": "shadowsocks", "transport": "tcp",
         "security": "none", "port": port("SS_PORT"), "host": host,
         "enabled": True})[0])
# first panel user so configs exist immediately
st, users = req("GET", "/api/users")
names = [u.get("username") for u in users] if isinstance(users, list) else []
if os.environ["ADMIN_USER"] not in names:
    print("user", req("POST", "/api/users",
        {"username": os.environ["ADMIN_USER"], "duration_days": 365,
         "volume_gb": 0})[0])
# telemetry agent token (saved 600, never printed)
if not os.path.exists(f"{root}/agent.token"):
    st, tok = req("POST", "/api/telemetry/token/rotate", {})
    token = tok.get("token") if isinstance(tok, dict) else None
    if token:
        fd = os.open(f"{root}/agent.token", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, token.encode()); os.close(fd)
        print("agent token saved")
print("api setup done")
PY

# restart everything once so watcher/agent/cores pick up fresh state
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
if [ -n "$DOMAIN" ]; then
  say "آدرس پنل / panel URL : https://$DOMAIN"
else
  say "آدرس پنل / panel URL : https://<دامنه شما>.go.altare.global"
  say "  در Altare ← Domains یک دامنه HTTPS بسازید و به پورت $P1 وصل کنید،"
  say "  بعد دوباره با --domain همان دامنه اجرا کنید تا لینک‌ها درست شوند."
  say "  Create an HTTPS domain in Altare > Domains -> port $P1, then re-run with --domain."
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
say "Hysteria2 خاموش است تا تست واقعی گوشی پاس شود / gated off until phone test."
