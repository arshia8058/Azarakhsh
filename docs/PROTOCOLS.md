# Vireon Protocols — Honest Status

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

## Inbounds (professional panels) / Hysteria2 removed

Hysteria2 was removed by owner request: it is no longer listed,
generated for new users, diagnosed, or included in subscriptions
(legacy code remains disabled). WireGuard stays (move it to the new
allocated port in protocol settings).

**Inbounds** page/API (`/api/inbounds` CRUD): multiple inbounds for
VLESS/VMess/Trojan/Shadowsocks with transports
`tcp/ws/grpc/httpupgrade/xhttp`, security `none/tls/reality`,
port/path/host/SNI, enable/disable. Shadowsocks is enabled by
default (tcp/none). Enabled inbounds drive subscription links.
Core config: `GET /api/inbounds/config?engine=singbox` (xhttp
rejected — sing-box has no xhttp) or `?engine=xray` (all transports
+ reality). Reality needs `extra.reality_public_key` for links and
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
VMess links carry `aid=0` + `scy=aes-128-gcm` (AEAD); the sing-box
inbound user field is spelled `alterId` (`alter_id` is rejected).

## MTProto shared secret + sponsor channel

mtg serves exactly ONE secret: per-user MTProto secrets can never
match the core (this was the "Telegram proxy doesn't work" root
cause). The panel keeps one shared secret (`proto_mtproto_secret`,
encrypted at rest, auto-generated, rotatable via
`PUT /api/protocols/mtproto` `settings.mtproto_secret`); every
user's `tg://proxy` link uses it, FakeTLS form `ee<secret><hex(sni)>`
when `settings.sni` is set. `GET /api/protocols/mtproto/server-config`
returns the mtg shape plus ready `mtg_config_toml`.

Sponsor channel: set `settings.sponsor_channel` (@channel, panel
display) and `settings.adtag` (32 hex from @MTProxybot, which binds
the channel to the proxy). The adtag is emitted into the mtg TOML;
without it `sponsor_active=false` and Telegram shows no channel —
the panel never claims a sponsor that is not configured. Deploy:
write the TOML to the mtg config path, restart mtg, keep nginx
stream SNI routing for the FakeTLS domain to mtg's port.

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
WebSocket frame pump: v2ray-plugin clients speak v2ray mux framing
inside the WS stream, and pumping it raw into the SS inbound breaks
AEAD auth (chacha20poly1305 failure — config pings, zero traffic).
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
