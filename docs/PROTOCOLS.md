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
