# AZARAKHSH Protocols — Honest Status

This document states exactly what is and is not proven for each protocol.
It must be updated whenever real testing happens; until then, nothing here
may be read as "this protocol works end to end".

## Current status (all protocols)

- **Config generation: implemented by backend adapters, validated
  structurally** (unit tests / structural validation of the generated
  config, per `docs/ARCHITECTURE.md`). Subscription links and per-user
  credentials are generated from these configs.
- **Real end-to-end test:** on the owner-approved Altare test sandbox,
  VLESS/VMess/Trojan (WS/TLS via the HTTPS domain), MTProto and
  Shadowsocks (direct, measured ~300 Mbps server-side and confirmed fast
  on the owner's phone) work with real clients. WireGuard is
  server-healthy but the owner's ISP filters its UDP path. See
  `docs/altare/README.md`. Mock/unit tests are never claimed as real
  protocol proof, and a clean-Ubuntu systemd E2E is still pending.
- **The installer installs no proxy/VPN core.** `installer/install.sh`
  installs only the panel. sing-box, WireGuard tooling, MTProto
  proxies, etc. are not installed, started, or configured by the installer,
  and no protocol port is opened unless the operator explicitly lists it in
  `VIREON_ENABLED_PORTS`.

## Per-protocol status

| Protocol | Adapter / config generation | Structural validation | Real E2E test | Core installed by installer |
|---|---|---|---|---|
| VLESS | sing-box config generation | validated (unit/structural) | E2E on Altare (WS/TLS, real client) | No |
| VMess | sing-box config generation | validated (unit/structural) | E2E on Altare (WS/TLS, real client) | No |
| Trojan | sing-box config generation | validated (unit/structural) | E2E on Altare (WS/TLS, real client) | No |
| Shadowsocks | sing-box config generation | validated (unit/structural) | E2E on Altare (direct TCP, owner-confirmed fast) | No |
| WireGuard | config generation | validated (unit/structural) | server-healthy; owner ISP filters UDP | No |
| MTProto | config generation | validated (unit/structural) | E2E on Altare (owner-confirmed) | No |
| Sudoku (experimental) | official SUDOKU-ASCII/sudoku sidecar config generation | validated (unit/structural) | **not phone-tested yet; links withheld until admin verifies** | No (separate pinned install script) |
| Hysteria2 (gated) | sing-box inbound via core_config (not inbound CRUD) | validated (unit/structural) | **re-added gated; not phone-tested yet; links withheld until admin verifies** | No |

## What "validated" means here

- Generated configs follow each protocol's documented format and pass the
  backend's structural validation and unit tests (fields present, types and
  ranges sane, credentials well-formed, no user input reaching a shell).
- It does **not** mean: a real client connected, traffic flowed, usage was
  accounted correctly, expiry/volume enforcement cut a live session, or the
  config survives a real core's own validation. Those are E2E questions.

## What a real E2E test must cover (before claiming support)

On an owner-approved test server, per protocol:

1. Install the real core, apply a panel-generated config, core accepts it.
2. Connect with a real client using the panel-issued subscription/credentials.
3. Verify traffic flows and usage accounting in the panel matches reality.
4. Verify expiry and volume limits actually stop the user.
5. Verify restart/repair (`vireonctl repair`, service restart) restores service.
6. Record date, core version, client, and result in this file.

Only after a protocol passes all of the above may its row change from
"pending" to a dated "E2E tested" entry.

## Fundamental-fix mission (2026-12-20)

Root causes found on the Altare test deployment and fixed in code:

- **Hysteria2 never reached the server**: the generated link hard-coded
  `insecure=0&sni=<host>`; with an IP host and the core's self-signed cert
  (CN = panel domain) clients rejected TLS before sending any packet.
  Fix: per-protocol `sni` + `insecure` settings
  (`proto_hysteria2_sni`, `proto_hysteria2_insecure`, default insecure=1
  for self-signed mode, set 0 with a real cert). An IP host never becomes
  the SNI. On Altare set host=203.0.113.10, port=25167,
  sni=panel.example.com, insecure=true.
- **Hysteria2 blocked by Xray 26.2.6+ clients**: insecure/self-signed
  nodes are refused ("unencrypted connection") unless the link pins the
  cert. Fix: `pinned_ca256` protocol setting
  (`proto_hysteria2_pinned_ca256`, cert SHA256 fingerprint, 64 hex;
  openssl colon/uppercase form accepted and normalized) emitted as
  `pinnedCA256=<hex>` alongside `insecure=1`. Diagnostics warns while
  insecure is on without a pin. Get the fingerprint on the core host:
  `openssl x509 -in cert.pem -noout -fingerprint -sha256`.
- **WireGuard subnet mismatch**: peer addresses are 10.66.0.x (first 250
  users, 10.66.0.0/16 overall) and the server endpoint is 10.66.0.1/16;
  stale 10.66.66.2 fallbacks were removed. A core configured with a
  different endpoint subnet (e.g. 10.66.66.1/24) breaks return routing.
- **Subscription page**: `GET /sub/:token` negotiates content — browsers
  (`Accept: text/html`) get a Premium Dark RTL per-user page (status,
  volume used/remaining + progress, start/expiry/days left, active config
  count, server/location list with flag); clients keep base64 +
  `Subscription-Userinfo`. `?format=html|raw` overrides.
- **GeoIP + naming**: country is detected from the server public IP
  (`POST /api/server/geo/detect`, ipwho.is → ipapi.co fallback, 5s
  timeouts, cached in `geo_*` settings, manual override wins, Unknown —
  never guessed from hostname). All config names are
  `<flag> <Country> | <PROTOCOL>` (VMess `ps` included; MTProto `tg://`
  links have no standard remark field).
- **Health check**: `GET /api/server/health-check` runs concurrent
  TCP-connect probes (3s timeout, independent, error reason per
  protocol). It is not ICMP ping and does not prove the protocol
  handshake; UDP protocols (Hysteria2/WireGuard) are only TCP-probed, so
  treat their result as reachability of the port, not UDP health.

Real E2E status after this fix is still **pending redeploy + client test
on Altare**: VLESS/VMess/Trojan WS were client-verified working before
this fix; Hysteria2/WireGuard/MTProto must be re-tested with the new
links. Traffic accounting from the core is still not wired.

## Iran optimization (2026-12-20)

Plain UDP (WireGuard handshake, QUIC/Hysteria2) is fingerprinted and
throttled/blocked by some Iranian ISPs even when the server side is
healthy (HY2 server-side E2E 179-197ms while the phone client got -1).

- **Hysteria2 salamander obfs**: set `obfs_password` in the Hysteria2
  protocol settings (`proto_hysteria2_obfs_password`). The client link
  then carries `obfs=salamander&obfs-password=<pw>` and the generated
  sing-box inbound carries `"obfs":{"type":"salamander","password":...}`.
  Both sides must match exactly or packets are silently dropped; rotate
  the subscription after changing it. Diagnostics warns while obfs is
  off. Keep `pinnedCA256` set for Xray 26.2.6+ clients.
- **AmneziaWG (preferred Iran route)**: enable `awg_enabled` in the
  WireGuard protocol settings and set `awg_port` to a UDP port that
  is open from outside (on Altare, reuse an allocated port whose UDP
  side is free, e.g. the direct-Shadowsocks TCP port). Subscriptions
  then carry an extra `amneziawg://` config (same keypair/address,
  MTU 1280, keepalive 25, endpoint on the same direct host as
  plain WireGuard) plus a
  `/sub/<token>/amneziawg.conf` download (button on the
  subscription page and in the panel user detail, with guidance
  to import the .conf into the official AmneziaWG app); plain
  WireGuard stays. Plain WireGuard endpoint host resolution:
  explicit per-protocol host, else `VIREON_FRONT_DOMAIN`, else the
  global host setting — the global host is often the HTTPS-proxy
  panel domain, which does not forward UDP. Diagnostics
  (`/api/protocols/diagnostics`) warns when the effective WG host
  is empty/`example.com`/a `*.go.altare.global` HTTPS-proxy
  domain, when WG/AWG ports collide (AWG enabled), or when either
  UDP port is absent from `VIREON_ALLOCATED_PORTS` (only when that
  env is set; unset = allocations unknown, no warning invented).
  Obfuscation params (Jc/Jmin/Jmax/S1/S2/H1-H4) are derived from the
  server public key, so links, .conf and server config always agree.
  Server side: `scripts/install_amneziawg.sh` (pinned official
  source build), `scripts/sync_awg.py` (panel -> awg0.conf) and
  `scripts/awg_server.sh`. With root + /dev/net/tun that runs the
  amneziawg-go TUN sidecar + NAT. Without TUN (Altare sandbox) it
  falls back to `scripts/awg_proxy.py`, a userspace obfuscation
  proxy: junk packets dropped, S1/S2 handshake padding stripped/
  re-added, H1-H4 magic headers translated to/from plain WG types
  1-4, packets relayed to the sing-box WireGuard endpoint (port
  from the `# VireonWGUpstreamPort` comment in awg0.conf or
  `VIREON_WG_UPSTREAM`). The AWG client computes handshake mac1
  over the obfuscated packet, so the proxy recomputes mac1 after
  stripping (server public key) and on replies after re-adding
  S2/H2 (peer public key, peer identified by decrypting the
  initiation static key); keys are read from awg0.conf. The
  decrypted peer key is accepted for reply mac1 even when absent
  from the conf [Peer] list (sing-box is the authenticator; a
  stale list must not break legitimate peers), every new
  initiation replaces/clears the session peer key, the conf peer
  list reloads on awg0.conf mtime change, and the proxy logs
  first-packet-per-session plus periodic stats
  (`VIREON_AWG_STATS_INTERVAL`, default 60s) with sizes/direction/
  counts only — no keys, no client IPs. Session
  crypto stays end-to-end client <-> sing-box. Force with
  `VIREON_AWG_MODE=proxy|tun`. Client must support AmneziaWG
  (ZedSecure and the official AmneziaWG app do; plain WireGuard
  apps do not).
- **WireGuard over WebSocket**: enable `wg_ws` in the WireGuard
  protocol settings (`proto_wireguard_wg_ws=1`, path from the protocol
  `path` setting, default `/wg-ws`). Plain WG UDP then rides a WSS
  tunnel: run a wstunnel-compatible server endpoint on the panel domain
  forwarding to the WG UDP port, and on the client
  `wstunnel client -L udp://127.0.0.1:<port>:<host>:<port> wss://<domain>/wg-ws`
  with the .conf `Endpoint = 127.0.0.1:<port>` (the downloaded .conf
  includes this guidance as comments when wg_ws is on). Without the
  server-side WS endpoint this option alone does not connect.
- WS/TLS protocols (VLESS/VMess/Trojan on 443) remain the most reliable
  on Iranian networks; UDP protocols are best-effort per ISP.

## Inbounds (professional panels) / Hysteria2 gated

Hysteria2 was removed 2026-12-20 and re-added gated (like Sudoku):
listed, default OFF + unverified, new users get it disabled, and no
link reaches any subscription format (raw/HTML/Clash/sing-box)
until an admin sets `hysteria2_verified` after a real phone test.
It is NOT inbound CRUD; `core_config` emits the `hysteria2-in`
sing-box inbound (active users, stats included) when enabled, so
the core can run for the phone test before verification. UDP port
must not collide with WireGuard/AmneziaWG (equal TCP ports are
fine). Cert/key paths are settings (`cert_path`/`key_path`,
generic `/etc/vireon/...` defaults); `scripts/sync_inbounds.py`
now mints/verifies that persistent cert during sync (via
`scripts/hysteria2_cert.py`, CN/SAN=SNI, existing certs checked
for SAN/expiry/key match and never silently re-minted, since a
new cert changes the pin), fails the sync before install on a
pin mismatch, and reports the fingerprint back to diagnostics
so the exact `pinned_ca256` to save is visible. A missing cert
previously failed `sing-box check` for the WHOLE merged config,
freezing every protocol on the stale host config. The sing-box
sync merge is panel-authoritative: host `log`/`outbounds`/
`route`/`dns`/`experimental` sections never override the panel
(only allowlisted manual inbounds/endpoints and the clash API
secret carry over), and dangling route/DNS references or
duplicate TCP/UDP listen ports fail before install. Clash carries the pin as
`fingerprint`; sing-box has no cert-fingerprint field (its SPKI
pin is a different value), so the pin is not emitted there.
WireGuard stays (move it to the new allocated port in protocol
settings).

**Inbounds** page/API (`/api/inbounds` CRUD): multiple inbounds for
VLESS/VMess/Trojan/Shadowsocks with transports
`tcp/ws/grpc/httpupgrade/xhttp`, security `none/tls/reality`,
port/path/host/SNI, enable/disable. Shadowsocks is enabled by
default (tcp/none). Enabled inbounds drive subscription links.
Core config: `GET /api/inbounds/config?engine=singbox` (everything
except xhttp; xhttp inbounds are reported under `sidecar` with
`xray_required: true` instead of failing the whole config) or
`?engine=xray` (ONLY xhttp inbounds — the xray sidecar config).
sing-box has no xhttp transport, so xhttp is served by a small
Xray-core sidecar on loopback behind nginx: install it with
`scripts/install_xray.sh` (pinned version, SHA-256 verified; or
`VIREON_INSTALL_XRAY=1` in the installer, which also installs
`vireon-xray.service`), and run `scripts/sync_xray.py` in the host
sync watcher next to `sync_inbounds.py`/`sync_nginx_routes.py`
(`VIREON_XRAY_CONFIG`, `VIREON_XRAY_BIN`,
`VIREON_XRAY_RESTART_CMD`). The sync validates with
`xray run -test`, writes atomically, restarts the sidecar, and
rolls back on failure. Honest fallback: enabled xhttp inbounds
with no xray binary make `sync_xray.py` exit non-zero with install
instructions and leave the previous config untouched — xhttp
configs do not work until the sidecar runs; with no xhttp inbound
it writes an idle empty-inbounds config. Domain-mode xhttp listens
on 127.0.0.1 plain HTTP (nginx terminates TLS on domain:443, path
route generated like other domain inbounds); the subscription
link is `domain:443`, `type=xhttp&mode=auto&security=tls`.
`sync_xray.py` normalises behind-nginx xhttp inbounds (loopback,
security none) to `xhttpSettings` mode `packet-up` and host `""`
before install: the panel-generated front-domain host did not
match the Host nginx forwards, so xray answered 404 (measured on
the Altare sandbox 2026-12-22; packet-up + empty host restored
real traffic). The link stays `mode=auto` because an Xray client
in auto mode over TLS selects packet-up, so client and server
agree; direct tls/reality xhttp inbounds are not normalised.
Reality needs `extra.reality_public_key` for links and
`extra.reality_private_key`+`reality_short_id` for the core; the
private key is masked in list/create/update responses.

Inbound `extra.public_port`/`extra.public_host` set the client-facing
endpoint when the core listens behind a reverse proxy (e.g. listen
11001, clients dial domain:443); `extra.tls_mode="proxy"` means the
proxy terminates TLS and the core inbound stays plain. The generated
sing-box config includes loopback `clash_api` + `v2ray_api` stats so
regenerating it does not drop telemetry/presence. Mock/unit tests are
never claimed as real protocol proof; phone tests decide.

Host sync must use `scripts/sync_inbounds.py`, which fetches the
config from the panel API (credentials decrypted server-side) and
refuses to write if any `enc:` ciphertext appears. Never build
singbox.json by reading credentials from the panel DB directly —
they are encrypted at rest, and copying ciphertext broke auth for
every TCP protocol on 2026-12-20 while WireGuard kept working.
The sing-box core config also carries the WireGuard **endpoint**
(`endpoints[]`, peers = truly-active users only: enabled, started,
not expired, volume left — same filter for inbound users), and
`GET /api/protocols/{protocol}/server-config` returns the real core
config (WG private key included). Both are owner/admin only.
`sync_inbounds.py` replaces any host WireGuard endpoint/inbound
with the panel one (stale peers never survive; WG disabled in the
panel removes it), keeps host-only inbounds only when allowlisted
via `VIREON_HOST_INBOUND_TAGS` (deleted in panel = deleted on
host), runs under flock, gates on `sing-box check` whenever a
sing-box binary is present (`VIREON_SINGBOX_BIN`), and restarts via
`VIREON_SINGBOX_RESTART_CMD` with rollback + restart on failure.
`sync_awg.py` likewise removes `awg0.conf` and stops the sidecar
(`VIREON_AWG_STOP_CMD`, else the restart command) when AWG/WG is
disabled, and rolls back + restarts on restart failure. The hourly
maintenance pass auto-disables expired/volume-exceeded users, so
they drop out of the next sync (see "Enforcement, counting and
housekeeping" below for the exact schedule and its honest limits). `awg_port` must differ from the
plain WireGuard port (rejected in the panel). WG/AWG client links
carry `dns=` and `allowedips=0.0.0.0/0` only — no `::/0`, the WG
subnet has no IPv6. The AWG proxy translates H2 handshake
responses from clients and caps sessions
(`VIREON_AWG_MAX_SESSIONS`, default 1024). Every sync script
(`sync_inbounds.py`, `sync_awg.py`, `sync_mtproto.py`,
`sync_sudoku.py`) logs a loud stderr WARNING when a config
changed/was removed on disk but its `*_RESTART_CMD`/`*_STOP_CMD`
is empty — the running core keeps the old config/peers until
restarted. Exit stays 0 deliberately: the host sync watcher is
not in this repo, so its loop semantics are unknown and a
non-zero exit could kill a `set -e`-style watcher (stopping all
other syncs), while the next poll is "unchanged" either way.
`sync_inbounds.py` also prunes old singbox.json backups next to
the config to the newest 10 (`VIREON_SINGBOX_BACKUP_KEEP`) on
every successful sync.
VMess links carry `aid=0` + `scy=aes-128-gcm` (AEAD); the sing-box
inbound user field is spelled `alterId` (`alter_id` is rejected).

## MTProto secret groups + Telegram Sponsored Channel

The MTProto core is **telemt** (https://github.com/telemt/telemt,
TELEMT Public License 3; separate executable, attribution kept in
`scripts/install_telemt.sh`). mtg v2 removed adtag support, so it
cannot show a sponsored channel at all — the old panel fields that
emitted `adtag =` into an mtg TOML never worked on that core.

How the sponsored channel really works: the channel is **not**
encoded in the proxy secret. The operator registers host:port + the
bare 32-hex secret in @MTProxybot, receives a 32-hex adtag, sets the
promoted **public** channel in the bot (`/myproxies` -> Set
promotion), and the core presents the adtag to Telegram's middle
proxies on every connection (`use_middle_proxy = true`). Telegram
then pins the channel atop the user's chat list; it is not shown to
accounts already subscribed, and changes can take ~1 hour.

Model in the panel (hamburger menu «کانال اسپانسری تلگرام»): each
sponsor channel is a secret **group** with its own secret + adtag
(both encrypted at rest). Users assigned to a channel (explicitly,
or via apply-to-all) get `tg://proxy` links with that group's
secret; everyone else keeps the default shared secret
(`proto_mtproto_secret`). Per-user opt-in (`users.sponsor_enabled`,
checkbox «عبور از کانال اسپانسری تلگرام» in the user create/edit
form, default ON = previous behaviour): unchecking a user wins over
assignment and apply-to-all — their link always carries a
non-sponsor secret. With a legacy channel that reuses the shared
secret, opted-out users get a dedicated `direct` telemt secret
(`proto_mtproto_direct_secret`, encrypted) and the legacy adtag is
scoped to the `default` user via `[access.user_ad_tags]` instead
of the global `ad_tag`, so the opt-out is real there too.

**Split instances.** While a sponsor is active, TWO telemt
instances run behind the same public front port, split by FakeTLS
SNI in nginx stream (`ssl_preread`), so only sponsor traffic pays
the middle-proxy hop:

- **Sponsor instance** (`telemt.toml`, middle-proxy): `default` +
  `sponsor_<id>` groups, `[access.user_ad_tags]` per group, sponsor
  SNI (`proto_mtproto_sni`), API on `127.0.0.1:9091`. Secret, port,
  SNI and the @MTProxybot registration are unchanged. The
  non-sponsor secret stays as a grace entry so pre-split links keep
  working until the user refreshes their subscription.
- **Direct instance** (`telemt-direct.toml`, direct-DC): only the
  non-sponsor secret (`direct` group; the dedicated direct secret
  for a legacy channel, else the shared secret), NO ad tags, own
  FakeTLS SNI (`proto_mtproto_direct_sni`, default `www.google.com`,
  always distinct from the sponsor SNI — a configured equal value
  falls back with a warning), loopback-only listen
  (`proto_mtproto_direct_port`, default 10005), API on
  `127.0.0.1:9092`. Links still carry the public front host/port;
  only the SNI (and secret, for legacy) differs.
- The direct instance is prepared whenever a sponsor is active,
  even if nobody has opted out yet, so flipping a user's checkbox
  works after one subscription refresh + one sync poll.
  **Non-sponsor users must refresh their subscription** after the
  split is deployed to get the direct-SNI link.
- No sponsor active: single direct-DC instance exactly as before
  (all groups, sponsor SNI); `telemt_direct_config_toml` is null
  and sync removes/stops the direct instance.

FakeTLS form in links: `ee<secret><hex(sni)>`, SNI in
`[censorship] tls_domain`.

Honest status: a channel is `active` only when enabled with a valid
adtag; without an adtag it is `incomplete` and links do not change.
Rotating a channel secret clears its adtag (the @MTProxybot
registration is bound to the old secret) until re-registered.
Legacy single sponsor settings (`proto_mtproto_sponsor_channel` /
`proto_mtproto_adtag`) import once into an apply-to-all channel
reusing the shared secret, so an existing registration keeps
working. `GET /api/protocols/mtproto/server-config` returns the
telemt shape plus ready `telemt_config_toml` (legacy field name
`mtg_config_toml` carries the same text for older tooling),
`telemt_direct_config_toml` (null when no sponsor is active),
`mtproto_split`, `direct_sni`/`direct_port`, per-instance detail
under `instances`, and a `subscription_refresh_note`.

Transport mode is automatic: middle-proxy (ME) mode costs an extra
hop through Telegram middle-end servers, so it is enabled ONLY
while a sponsor adtag is actually active (system on + enabled
channel + valid adtag) — and then only on the sponsor instance.
With no active sponsor the generated config uses direct-DC mode
(`use_middle_proxy = false`, telemt docs: straight TCP to Telegram
DCs, simple and fast; no ad_tag or CDN-DC support) plus
`fast_mode = true`. Saving the first valid adtag flips the sponsor
instance to middle mode and prepares the direct instance;
disabling/removing the last one flips back and removes it.
Sponsor secrets, links and the @MTProxybot registration are
unaffected; non-sponsor links change SNI (refresh required, old
links keep working via the grace entry). The sync script restarts
a core only when its config file actually changed, and refuses a
direct config that carries ad tags (the channel could never show).

Overhead keys (verified against upstream telemt
`docs/Config_params/CONFIG_PARAMS.en.md`; unverified keys are never
emitted): `beobachten = false` (per-IP forensic buckets + JA3/JA4
file appends off) and `[general.telemetry] me_level = "silent"`;
core/user counters stay enabled so stats work. Optional
`proto_mtproto_middle_pool_size` (0 = omit) emits
`middle_proxy_pool_size` on the sponsor instance for deploy A/B —
upstream documents it as a non-enforcing compatibility input
(normalized to `max(v,1)`; ME writer targets come from the floor
policy), so it may change nothing observable. Never present it as
a speed guarantee.

**Stats.** `GET /api/sponsor-channels/mtproto-stats` (owner/admin)
proxies the telemt loopback API (`127.0.0.1:9091`, direct `:9092`
when split) with a 1.5s timeout and graceful unavailable. Paths
`/v1/stats/summary` + `/v1/users` are verified for telemt 3.5.17
via its `/v1/capabilities` listing (upstream issue #980); response
field names are best-effort — only an allowlist of numeric counters
is copied (secrets/links/IPs never pass through), unrecognized
shapes report unavailable, and live field verification on the
deploy host is still required. Counters are per secret **group**
only: MTProto traffic is NOT counted toward per-user volume, and
disabling/expiring a panel user does NOT revoke MTProto access
(shared group secrets).

Deploy: `scripts/install_telemt.sh [dest]` installs pinned telemt
3.5.17 (musl, release .sha256 verified). `scripts/sync_mtproto.py`
fetches the server-config (owner/admin only), rejects `enc:`
ciphertext, validates the pair (sponsor middle while a direct
sibling exists, direct direct-DC with no ad tags, distinct listen
port/SNI/API port) + 32-hex secrets/tags, writes both files
atomically mode 600 (`VIREON_MTPROTO_CONFIG`,
`VIREON_MTPROTO_DIRECT_CONFIG` default `telemt-direct.toml` beside
it), restarts changed instances via `VIREON_MTPROTO_RESTART_CMD`
and `VIREON_MTPROTO_DIRECT_RESTART_CMD` (direct falls back to the
sponsor pair), rolls BOTH files back on restart failure, and warns
loudly (exit 0) on an empty effective command. MTProto disabled
removes both configs and stops both cores. The host must run a
SECOND telemt process for `telemt-direct.toml` (own state/cache
dir) whenever the panel emits it. telemt needs writable state dirs
(proxy-secret cache, tlsfront) and
outbound access to core.telegram.org, STUN and Telegram middle
proxies. **NAT caveat:** middle-proxy key derivation mixes in the
proxy's public source IP:port; behind a port-rewriting NAT (shared-IP
sandboxes like Altare) the ME handshake may fail and telemt falls
back to direct-DC — proxy works, sponsored channel silently does
not show. This must be verified live per host; it is not proven by
config generation.

MTProto-shared front (2026-12-22): measured live on Altare, the
primary allocated port does not pass raw TCP from outside, so the
MTProto core on its own allocated port was unreachable. MTProto now
shares the single-port direct front: an nginx stream server owns the
front port with `ssl_preread`, maps the sponsor FakeTLS SNI
(`proto_mtproto_sni`) to the sponsor core on loopback, the direct
FakeTLS SNI (`proto_mtproto_direct_sni`) to the direct core on
`proto_mtproto_direct_port`, and defaults everything else to the
HTTPS front blocks on a loopback-only port (example
`127.0.0.1:25236`); no PROXY protocol. Stream tuning in the
template: `proxy_buffer_size 64k`, `proxy_timeout 1h`,
`proxy_connect_timeout 5s`, `proxy_socket_keepalive on`. Templates:
`installer/nginx-front-stream.conf.example` (stream context) + mode
B in `installer/nginx-front.conf.example`. Panel settings must match
the front so `tg://proxy` links point at it: `proto_mtproto_host` =
front domain (empty falls back to the global `host`),
`port_mtproto` = front port. **Host port-rewrite contract:** the
sponsor config carries `[server] port = port_mtproto` (the public
front port in shared mode), so the host wrapper rewrites it to the
loopback sponsor core port before starting telemt (e.g. front
25235 -> `127.0.0.1:10004`); that rewrite applies to the sponsor
config ONLY. The direct config already carries its loopback listen
port and bind and must not be rewritten.

## Enforcement, counting and housekeeping (honest limits)

- **Hourly maintenance schedule.** `serve` runs the first
  maintenance pass ~60 seconds after startup — promptly after an
  upgrade/restart, never gated on the backup interval — then one
  pass per hour. Each pass auto-disables expired/volume-exceeded
  users (they drop out of the next core-config sync), prunes old
  data per `data_retention_days`, sends deduped expiry/volume/
  resource warnings, and takes the scheduled backup **only if**
  `backup_schedule_enabled` is on (default OFF) and its interval
  is due. A panicking pass is logged and the hourly loop
  continues; there is no tight retry loop on weak servers.
- **Reading the log / proving a pass ran.** Every completed pass
  stamps `maintenance_last_run_at` (visible in `GET /api/settings`)
  and logs one whole-pass line (`maintenance pass ran_at=...
  users_disabled=... backup_ran=... backup_reason=...
  backup_last_run_at=...`). Do not read the backup fields as the
  maintenance state: with the backup schedule at its disabled
  default, `backup_ran=false backup_reason=disabled
  backup_last_run_at=0 backup_interval_hours=24` on every pass is
  expected and says nothing about enforcement — check
  `maintenance_last_run_at` / `users_disabled` instead. (Older
  builds logged only the backup sub-report under a "maintenance
  pass" label, which made a healthy hourly loop look dead.)
- **What auto-disable does and does not cut.** Disabling/expiring
  a user removes them from generated core configs at the next
  sync (sing-box inbound users incl. Hysteria2, WireGuard/
  AmneziaWG peers, Sudoku whitelist). It does **not** revoke
  MTProto access: telemt secrets are shared per secret group, so
  a disabled/expired user's existing `tg://proxy` link keeps
  working until the group secret is rotated. Live sessions are
  not killed by the panel itself; cores drop the user when they
  restart with the synced config (or via agent disconnects where
  supported).
- **Uncounted traffic (volume cap is bypassable there).**
  WireGuard/AmneziaWG usage and online state are NOT counted
  toward per-user volume, and MTProto traffic is group-level
  only, never per-user (see MTProto stats above). A user can
  therefore exceed their volume cap over WG/AWG/MTProto; the cap
  only bites on counted protocols. Sudoku counts only when the
  agent polls its controller (see Sudoku section). Per-user speed
  limits are stored, not enforced, unless the agent reports real
  enforcement for that user — never present them as active
  otherwise.
- **Sync warnings and backup pruning.** Every sync script logs a
  loud stderr WARNING and still exits 0 when a config changed on
  disk but its restart/stop command is empty (deliberate: the
  host sync watcher is not in this repo and a non-zero exit could
  kill a `set -e`-style watcher and stop all other syncs; the
  running core keeps the old config until restarted — fix the
  env, do not ignore the warning). `sync_inbounds.py` prunes
  singbox.json backups beside the config to the newest 10
  (`VIREON_SINGBOX_BACKUP_KEEP`) on every successful sync;
  scheduled panel backups prune to `backup_retention_count`.
- **Deploy-gated items are not live claims.** Hysteria2 (gated,
  default off/unverified, Altare UDP 25167, persistent cert) and
  the MTProto direct/sponsor split are code-complete and
  unit/integration tested only; neither is proven on the live
  host or a real phone until the deploy checklist in
  `docs/altare/README.md` is run and the owner confirms. The
  panel version is not bumped by these changes; release needs
  owner approval.

## Shadowsocks WS fallback (Iran)
Direct SS TCP to IP:port can be blocked/no-response on Iranian ISPs
while the panel domain:443 works. The panel auto-ensures a second
`shadowsocks-ws` inbound (ws+tls, path `/vireon-ss`, public
domain:443, name "WS") next to the direct SS inbound, so every
subscription carries both `Shadowsocks` (direct) and
`Shadowsocks WS` (v2ray-plugin over WSS). Host side: nginx
`location /vireon-ss` proxies WebSocket upgrades to 127.0.0.1:11005,
where the **real v2ray-plugin in server mode** must listen
(`scripts/install_v2ray_plugin.sh`, then `scripts/ss_ws_server.sh`
with `VIREON_SS_WS_HOST=<domain>` and
`VIREON_SS_UPSTREAM_PORT=<direct SS port>`), forwarding demuxed
streams to the direct SS inbound. Do NOT substitute a plain
WebSocket frame pump: pumping the WS stream raw into the SS inbound
breaks AEAD auth (chacha20poly1305 failure — config pings, zero
traffic). Mux is pinned OFF explicitly on both sides (`-mux 0` in
`ss_ws_server.sh`, `mux=0` in generated links, speed-test client,
Clash `mux: false` and sing-box `plugin_opts`): clients disagree on
the default (sing-box defaults mux on, ZedSecure sends non-mux —
measured 2026-12-21 as server-side `mux invalid metalen` while the
config pinged), so an unpinned side silently breaks the other.
sing-box cannot terminate SS-WS either; its shadowsocks inbound has
no `transport` field (verified 1.14.10). Bridge inbounds are
excluded from generated sing-box/xray config and reported under
`bridges` in the config API response (`kind: "v2ray-plugin"`,
`upstream`, `server_plugin_opts`). Verified end-to-end locally:
sing-box SS client + v2ray-plugin (client opts from the generated
link) -> v2ray-plugin server -> sing-box SS inbound, 20 MiB
download intact.

## Speed test (تست سرعت)
Hamburger menu → «تست سرعت» (owner/admin only). `POST /api/speedtest`
starts one run (409 while running, 20s cooldown after); `GET
/api/speedtest` polls progress/results. Each run measures, from the
server itself: a direct egress baseline, then per enabled config a
temporary sing-box client (mixed inbound on loopback, that config as
the only outbound, first enabled user's credential) downloads from
`VIREON_SPEEDTEST_HOST` (default speed.cloudflare.com) — latency is
time-to-first-byte, throughput is measured bytes/time (25MB cap, 6s
window). If the public endpoint is unreachable from the server
itself, the loopback inbound is tried and labelled
`endpoint_kind: "loopback"`. Honest limits: WireGuard throughput is
not measured (a real peer key would steal the user's endpoint
mapping), MTProto gets TCP-connect latency only, SS-WS needs the
v2ray-plugin binary (`VIREON_V2RAY_PLUGIN`, PATH, or
/opt/vireon/v2ray-plugin), and without a sing-box binary
(`VIREON_SINGBOX_BIN`/PATH/common locations) configs report
connect-ping only with `note_code: "no_singbox"` — never a fake
speed. Test volume counts toward the tested user's usage. The
phone-to-server path (e.g. from Iran) is not included.

## Open ports + per-user inbounds
Add-inbound form shows only ports that are really open/available,
from `GET /api/inbounds/ports`, each labelled by source:
`allocated` (host-forwarded ports from `VIREON_ALLOCATED_PORTS` env
or the `allocated_ports` setting, e.g. Altare allocations — the only
honest source for "open from outside" there) and `free` (common
ports verified bindable on this server right now). Listening ports
are read from /proc/net/*; ports used by enabled inbounds are never
offered, and creating/updating an enabled inbound on a port another
enabled inbound listens on is rejected. A custom port can always be
typed manually.
User create/edit accepts `inbound_ids` (multi-select in the form,
default all enabled). No selection stored = all enabled inbounds
(legacy users unchanged, new inbounds included); an explicit list
restricts that user's subscription links and core-config presence
to exactly those inbounds (migration 0008 `user_inbounds`).
WireGuard/MTProto stay governed by the protocol checkboxes.


## Auto domain inbounds (panel-domain:443, no allocated port)

Creating an inbound in **domain mode** (the form default, «روی دامنه
(۴۴۳)») just works on the panel domain :443, Arshia-Panel style: the
panel auto-assigns a free internal port (11001–11999) and a unique
path (`/vireon-<protocol>-<suffix>`), defaults host/SNI to the panel
domain, forces TLS terminated by the reverse proxy, and the
subscription link is `domain:443` + path. Many domain inbounds share
:443 via distinct paths — no allocated port per inbound. Transports:
ws/xhttp/httpupgrade/grpc (shadowsocks = ws via the v2ray-plugin
bridge, needs an enabled direct SS inbound). tcp/reality stay
**direct mode** (allocated/custom port on the server IP).

nginx routes for domain inbounds are generated by the panel
(`GET /api/inbounds/nginx`) — grpc/xhttp as **prefix** locations
(clients append `/<serviceName>/Tun` / session sub-paths; exact
`location =` never matches those, live 2026-12-22), ws/httpupgrade/SS-WS
exact. Each grpc route also gets an exact bare-path **shim**
(`location = <path>` with `grpc_pass …<path>/Tun`): the path is the
serviceName, and with a slash-bearing legacy serviceName
(`api/v1/<random>`) some clients POST the bare service path without
`/Tun` and the core 404s it (vmess-grpc, live 2026-12-22). New grpc
inbounds therefore get a single-segment neutral path
(`/api-<random>`, slash-free serviceName); existing ones keep their
path and are covered by the shim. Route regeneration merges manual
locations by (exact/prefix modifier, path), so a hand-written exact
location survives beside a generated prefix route for the same path,
while a manual copy of a generated block is replaced, not duplicated.
Routes are and applied either by the panel itself
when `VIREON_NGINX_ROUTES_FILE` (+ `VIREON_NGINX_TEST_CMD` /
`VIREON_NGINX_RELOAD_CMD`) is set, or by
`scripts/sync_nginx_routes.py` from the host sync watcher. Both write
atomically, run the nginx test, reload, and **roll back** to the
previous routes file on any failure; the create/update/delete API
response carries the honest `nginx.status`
(`applied`/`unchanged`/`not_configured`/`error`). One-time host setup:
inside the front domain's HTTP server block add
`include /opt/vireon/nginx/vireon-routes.conf;` (create the file
empty first, `nginx -t`, reload), then set the env above — or start
from `installer/nginx-front.conf.example`, which already wires the
include plus the decoy fallback and carries no static inbound
locations (static duplicates break `nginx -t` / shadow generated
routes and go stale when inbounds are added). Domain topology is recognised however the inbound was created
(legacy/manual rows without `extra.mode`/`public_port`, SS-WS
bridge, `tls_mode=proxy`, or a domain transport on an internal
11001–11999 port): links always carry `domain:443`, never the
internal port, and migration 0009 + startup backfill normalise
stored rows. Regeneration preserves hand-written `location`
blocks in the routes file (stale generated blocks are dropped),
so an empty/partial generation can never wipe manual routes.

## Iran / DPI defaults (client links)

Generated links and Clash/sing-box profiles use standard transport
settings that look like ordinary HTTPS on filtered networks:

- TLS links carry `fp=chrome` (uTLS Chrome ClientHello) and SNI/Host
  equal to the panel domain; no `allowInsecure`.
- ALPN is pinned per transport: `http/1.1` for ws/httpupgrade,
  `h2` for grpc/xhttp (grpc: `mode=gun`, `serviceName` = inbound path).
- VLESS links carry `packetEncoding=xudp` so UDP (DNS/QUIC) rides the
  TCP transport instead of depending on filtered UDP.
- New domain inbounds get neutral paths (`/api/v1/<random>`; grpc
  `/api-<random>` so its serviceName has no slash), not
  `/vireon-<protocol>-…`; existing inbounds keep their paths.
- xhttp appears only where the client supports it (base64 links for
  v2rayNG/Xray); it is omitted from Clash/sing-box profiles rather
  than emitted as a dead TCP entry. httpupgrade is emitted to
  Mihomo as ws + `v2ray-http-upgrade: true`.
- Fragment/mux are client-local settings with no standard share-link
  parameter, so they are not emitted; users can enable them in
  v2rayNG/Hiddify per config.


## Sudoku (experimental, independent sidecar)

Sudoku is an independent protocol served **only** by the official
[SUDOKU-ASCII/sudoku](https://github.com/SUDOKU-ASCII/sudoku) sidecar.
It is **not** sing-box Sudoku and **not** Xray's incompatible
Sudoku/finalmask. The upstream binary is GPL-3.0 and stays a separate
executable; no Sudoku code or binary is vendored into AZARAKHSH.

- **Install:** `scripts/install_sudoku.sh [dest]` downloads the pinned
  official release **v0.5.2-1** (commit
  `b1d1f0e767653d2c70e2ff814a01264c7dedf1f4`), verifies its SHA-256
  (amd64 `87b2330d…67699`, arm64 `0ff368bb…0bd5`; full hashes in the
  script), and installs only the `sudoku` binary (default
  `/opt/vireon/sudoku`). The panel installer still installs no core.
- **Sync:** `scripts/sync_sudoku.py` fetches
  `GET /api/protocols/sudoku/server-config` (owner/admin only),
  rejects any `enc:` ciphertext, validates the official shape with a
  hash-only whitelist, writes atomically mode 600 under an flock,
  restarts via `VIREON_SUDOKU_RESTART_CMD`, and rolls back + restarts
  on failure. When Sudoku is disabled **or the whitelist is empty**,
  the config is removed and the sidecar stopped
  (`VIREON_SUDOKU_STOP_CMD`, falling back to the restart command) —
  an empty whitelist must never risk an open server. Config path:
  `VIREON_SUDOKU_CONFIG`.
- **Keys:** the panel generates one master keypair lazily (first
  enable / server-config / user opt-in). The master private key and
  the controller secret are encrypted at rest and never appear in a
  subscription; the master public key appears only in the
  admin-only server config. Each user gets a derived 128-hex split
  key (encrypted at rest); the server whitelist carries only the
  16-hex user hash + alias. Honest caveat: by upstream design a
  split-key holder can recompute the master scalar (`r + k`), so
  per-user revocation depends on the whitelist always being emitted
  — which the panel and sync script both enforce.
- **Verified gate:** Sudoku defaults **off and unverified**. The
  protocols page has an independent toggle, port (default 8447) and
  httpmask mode (`legacy|stream|poll|ws|auto|off`), plus a
  **Verified** switch the admin sets only after a real phone test.
  Until `sudoku_enabled` **and** `sudoku_verified` are both true, no
  `sudoku://` link and no Clash entry is issued — never a fake link.
  The user create/edit form has an independent Sudoku checkbox
  (never pre-checked for new users).
- **Separate section & users:** Sudoku has its own hamburger-menu
  section with its OWN users (`sudoku_users` table: name, split key,
  volume, expiry, enabled, own subscription token) — independent of
  main panel users. Each Sudoku user gets a dedicated
  `/sudoku-sub/<token>` page/link. Sudoku configs are issued ONLY
  where Sudoku clients read them: Clash/Mihomo YAML
  (`?format=clash`, nested `httpmask: {disable, mode}`), sing-box
  JSON (`?format=singbox`, Hiddify/sing-box-extended `type: sudoku`
  with `aead_method`/`table_type`/`padding_*`/`http_mask` — Hiddify
  notes testing only Hiddify-to-Hiddify, so the verified gate
  stands), and the official `sudoku://` link. It is NEVER in the
  base64 v2ray subscription or the main subscription page
  (v2rayNG/Xray Sudoku is incompatible). Supporting clients:
  ClashMetaForAndroid, Hiddify, Sudodroid, ZedSecure, Anywhere
  (iOS), Sudoku Desktop. **FlClash is unconfirmed** (core switched
  to Concord in 0.9.6, Sudoku not in its listed protocols; older
  mihomo builds may work via Clash YAML — needs a real test).
- **Fixed parameters** (client/server must match exactly):
  AEAD `chacha20-poly1305`, table/ascii `prefer_entropy`, padding
  5/15 (the official short-link parser hard-codes it), multiplex
  off. Downlink is **packed by default**
  (`enable_pure_downlink: false`, panel toggle
  `sudoku_packed_downlink`, link flag `x:true`): pure downlink
  costs ~4x wire bytes like the uplink, packed costs ~1.33x, so
  packed is up to ~3x faster on download and burns ~3x less
  volume/CPU there. Uplink stays pure Sudoku (~4x) — that part is
  inherent to the protocol and cannot be configured away for
  forward proxy traffic. Turn packed OFF only if a client ignores
  the link's `x` flag (then it assumes pure and download breaks);
  Clash/sing-box entries always carry the explicit value. Subscription emits the official
  `sudoku://` short link and a Mihomo/Clash `type: sudoku` entry
  with the same values; the sing-box profile excludes Sudoku.
- **Transport reality:** Sudoku is **TCP-native; UDP is relayed via
  UDP-over-TCP** (no raw UDP listener). Pure encoding costs
  **roughly 4x wire overhead** (each payload byte becomes at least
  4 wire bytes) plus 5–15% padding: that is the uplink always,
  and the downlink only in pure mode (packed downlink ~1.33x).
  Displayed client "ping" is a fresh-connection delay test (TCP +
  Sudoku handshake + request ≈ several Iran→server RTTs), not
  ICMP latency; the Clash profile sets `unified-delay: true` so
  mihomo counts the second probe. Multiplex stays off because
  mihomo only supports mux in httpmask tunnel modes, not legacy.
  **FlClash ≥0.9.6 runs the Concord core, whose published
  protocol list has no Sudoku** — unsupported nodes are skipped
  with a warning, so a FlClash delay/speed result may not be
  Sudoku traffic at all. Test Sudoku with ClashMetaForAndroid
  (mihomo), Hiddify or Sudodroid, and check the FlClash version
  before trusting its numbers. The handshake uses a
  timestamp/nonce anti-replay check: **client and server clocks
  must be in sync within ~60 seconds** (NTP) or handshakes fail.
  `legacy` httpmask is one fake HTTP header then a raw stream (not
  CDN-friendly); `stream`/`poll`/`ws`/`auto` are HTTP/WebSocket
  tunnel modes. Without httpmask/TLS there is no TLS handshake, so
  filters that allow only TLS may block it.
- **Traffic counting:** the sidecar's documented external controller
  (`127.0.0.1:19090`, Bearer secret) exposes `GET /users` with
  cumulative per-user `upTotal`/`downTotal` **wire bytes** (overhead
  included). Set `VIREON_SUDOKU_URL` + `VIREON_SUDOKU_SECRET[_FILE]`
  on the agent and it polls/diffs them like V2Ray stats
  (`sudoku:<username>`, protocol `sudoku`). **Without that agent
  config, Sudoku traffic is NOT counted** toward user volume — the
  panel diagnostics and protocols page say so.
- **Proof status:** config generation, key derivation (checked
  against the official `-keygen` example), link/Clash shape, the
  verified gate and no-master-leak are unit/integration tested.
  **No real phone E2E yet** — that is exactly what the Verified
  switch waits for. No proxy core was run on the development VM.
