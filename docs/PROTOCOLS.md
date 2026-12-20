# Vireon Protocols — Honest Status

This document states exactly what is and is not proven for each protocol.
It must be updated whenever real testing happens; until then, nothing here
may be read as "this protocol works end to end".

## Current status (all protocols)

- **Config generation: implemented by backend adapters, validated
  structurally** (unit tests / structural validation of the generated
  config, per `docs/ARCHITECTURE.md`). Subscription links and per-user
  credentials are generated from these configs.
- **Real end-to-end test: PENDING.** No protocol has been run against a real
  client on a real server yet. Real E2E validation requires an
  owner-approved test server; it is deliberately NOT performed on the build
  VM, and mock/unit tests are never claimed as real protocol proof.
- **The installer installs no proxy/VPN core.** `installer/install.sh`
  installs only the panel. sing-box, Hysteria2, WireGuard tooling, MTProto
  proxies, etc. are not installed, started, or configured by the installer,
  and no protocol port is opened unless the operator explicitly lists it in
  `VIREON_ENABLED_PORTS`.

## Per-protocol status

| Protocol | Adapter / config generation | Structural validation | Real E2E test | Core installed by installer |
|---|---|---|---|---|
| VLESS | sing-box config generation | validated (unit/structural) | **pending** owner-approved server | No |
| VMess | sing-box config generation | validated (unit/structural) | **pending** owner-approved server | No |
| Trojan | sing-box config generation | validated (unit/structural) | **pending** owner-approved server | No |
| Shadowsocks | sing-box config generation | validated (unit/structural) | **pending** owner-approved server | No |
| Hysteria2 | config generation | validated (unit/structural) | **pending** owner-approved server | No |
| WireGuard | config generation | validated (unit/structural) | **pending** owner-approved server | No |
| MTProto | config generation | validated (unit/structural) | **pending** owner-approved server | No |
| OpenVPN (TCP) | .ovpn profile generation | validated (unit/structural) | **pending** owner-approved server | No |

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
  the SNI. On Altare set host=195.63.225.54, port=25167,
  sni=vireon-panel.go.altare.global, insecure=true.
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

## OpenVPN (TCP) (2026-12-20)

Panel support added: OpenVPN is the 8th protocol, TCP transport only
(UDP is blocked/throttled on the target networks; TCP can share the
allocated TCP port path like the other TCP protocols).

- **Credential**: per-user password generated at user creation
  (backfilled for existing users on startup); username is the panel
  username, auth is `auth-user-pass`.
- **Settings** (Protocols page / `PUT /api/protocols/openvpn`):
  host, port (default 1194), transport `tcp`, `ca_cert` (CA PEM,
  embedded in the profile), `cipher` (default `AES-256-GCM`),
  `auth_digest` (default `SHA256`).
- **Delivery**: file-based, no share link. The subscription page shows
  a «دانلود فایل OpenVPN» card and `GET /sub/:token/openvpn.ovpn`
  returns the profile (`proto tcp-client`, `remote-cert-tls server`,
  embedded `<ca>` + inline `<auth-user-pass>`) — only for the token's
  own active user, and only once a CA is configured (no broken
  download without one; diagnostics warns while `ca_cert` is empty).
  The base64 subscription stays link-only (7 lines) so proxy clients
  are not broken by a non-link entry.
- **Server side**: generated server config shape is available at
  `GET /api/protocols/openvpn/server-config` (type `openvpn`,
  `proto tcp-server`, users with panel passwords, CA/cert/key paths
  under `/etc/vireon/`). The installer does **not** install an OpenVPN
  core; the operator must run one with the same CA/cipher/auth and a
  user-pass verifier matching panel credentials, service name
  `vireon-openvpn`.
- **Honest status**: config generation + structural validation only.
  Real E2E (core accepts config, client connects over TCP, traffic +
  expiry/volume enforcement) is **pending** an owner-approved server
  test, same as the other protocols.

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
