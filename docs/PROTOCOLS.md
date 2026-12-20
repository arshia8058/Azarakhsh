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
