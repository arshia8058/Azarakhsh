# AZARAKHSH core telemetry agent

Single-file Python 3 (stdlib only, no pip dependencies) agent that runs
next to sing-box on the proxy server and reports real connections and
traffic to the AZARAKHSH panel (`POST /api/telemetry/ingest`, contract in
[`../docs/TELEMETRY.md`](../docs/TELEMETRY.md)). It also executes the
panel's disconnect list and acks only after verifying a connection is
actually closed.

```
sing-box ── Clash API /connections ──┐
         └─ V2Ray stats gRPC (opt.) ─┤─ vireon-agent ──▶ AZARAKHSH panel
                                     │   ◀── disconnect list ──┘
                                     └─ DELETE /connections/{id} ─▶ sing-box
```

## What sing-box actually exposes (read this first)

Verified against upstream sing-box docs/source descriptions
(2026-12); **not yet verified against a live sing-box on a server**:

| source | what you get | what you do **not** get |
|---|---|---|
| Clash API `GET /connections` (`experimental.clash_api.external_controller`, build tag `with_clash_api`, included in official builds) | connection id (uuid), cumulative `upload`/`download`, `start`, `metadata{network, type="inboundType/inboundTag", sourceIP, sourcePort, destinationIP/Port, host}`; `DELETE /connections/{id}` closes one connection | **the authenticated user** — stock sing-box does not put it in the Clash JSON. No app/device/country. Closed connections are not listed, so final bytes between the last poll and close are unobservable. |
| V2Ray API `StatsService.QueryStats` (gRPC/h2c, `experimental.v2ray_api`) | per-user cumulative counters `user>>>NAME>>>traffic>>>uplink\|downlink` | Only in builds compiled with `-tags with_v2ray_api` — **not in official release binaries**. Only users listed in `stats.users` are counted. No connection list, no source IP, no per-connection kill. |

Consequences for username mapping — pick one:

1. **V2Ray stats (recommended for shared inbounds):** set
   `VIREON_V2RAY_STATS_ADDR`. Traffic deltas come from per-user
   counters (reported as a synthetic `stats:<username>` connection,
   only when bytes actually moved, so "online" means "moved traffic
   recently"). Clash connections still provide presence/IP/protocol
   **if** they can be mapped (options 2/3); unmapped ones are counted
   and logged, never guessed. Disconnect of a `stats:` entry cannot
   kill individual connections: the agent closes that user's mapped
   Clash connections if any and deliberately does **not** ack the
   stats entry. Real enforcement then needs the user disabled/removed
   in the core config (your sync watcher) — the panel disconnect
   alone is not a kill switch in this mode.
2. **Per-user / single-user inbounds:** `VIREON_INBOUND_USER_MAP=
   vless-alice-in=alice,...` maps an inbound tag to a username. Then
   Clash deltas, IPs, device limit (by IP) and real disconnect+ack
   all work per connection.
3. **A sing-box build/fork emitting `metadata.user`:** picked up
   automatically (also `authUser`/`inboundUser`).

Other honest limitations:

- **Behind nginx (WS inbounds):** sing-box sees nginx as the source,
  so `sourceIP` is `127.0.0.1` for those connections. Device limit
  by IP then collapses to one device. The agent reports what the
  core says; it does not invent the real client IP.
- **Sudoku** (official SUDOKU-ASCII/sudoku sidecar) is polled via
  its documented external controller `GET /users` when
  `VIREON_SUDOKU_URL` is set: cumulative `upTotal`/`downTotal` wire
  bytes (the ~4x Sudoku overhead included) are diffed per user and
  reported as `sudoku:<username>` with protocol `sudoku`; presence
  comes from live `conns` or recent traffic. Without
  `VIREON_SUDOKU_URL`, Sudoku traffic is **not counted**.
- **MTProto (mtg)** is a separate process and is not covered.
  **WireGuard** endpoint flows in the Clash API are unverified —
  treat as not covered until observed live.
- Direction assumption: Clash `upload` = client→server (user upload),
  `download` = server→client; V2Ray `uplink`/`downlink` likewise.
- First sight of a pre-existing connection/counter baselines at
  delta 0 (its earlier bytes are not dumped), so agent start/state
  loss can undercount but never double-count. A connection that
  starts after the previous snapshot counts its full totals.
- Counter reset (core restart, id reuse): delta = current value
  (bytes since reset), never negative.

## Delta delivery semantics (panel cannot deduplicate)

Reports go through a persisted outbox (`VIREON_STATE_FILE`, written
before sending; counters and pending acks/disconnects live there too):

- **Panel connect failure** (refused/DNS/TLS): nothing was applied →
  outbox kept, exponential backoff (5s → `VIREON_MAX_BACKOFF_SECONDS`),
  core polling continues and deltas keep merging. No loss, no dup.
- **HTTP 4xx** (401 wrong token, …): not applied → kept + backoff.
  Fix the token/config and the backlog is delivered.
- **Ambiguous failure** (timeout/reset after connect, HTTP 5xx): the
  panel may already have applied the deltas. They are **dropped, not
  resent** (byte counts logged), per the contract's "resend only if
  you are sure it was not applied". Live presence re-reports next
  poll with fresh deltas. Exactly-once is impossible here; the agent
  chooses never-duplicate over never-lose for this case only.
- Unknown usernames are rejected by the panel and logged once per
  change; those deltas are not replayed.
- Acks are idempotent on the panel and are retried until confirmed.
- Outbox is capped (`VIREON_MAX_OUTBOX_ENTRIES`); overflow drops the
  oldest *ended* entries and logs the lost bytes.

## Configure sing-box

Clash API (bind loopback only — it can kill connections; always set a
secret):

```json
"experimental": {
  "clash_api": {
    "external_controller": "127.0.0.1:9090",
    "secret": "<long-random-secret>"
  }
}
```

V2Ray stats (only if your sing-box was built with `with_v2ray_api`;
`stats.users` must list every AZARAKHSH username — your config sync must
regenerate this list when users change, and new users are uncounted
until it does):

```json
"experimental": {
  "v2ray_api": {
    "listen": "127.0.0.1:10085",
    "stats": {
      "enabled": true,
      "users": ["alice", "bob"]
    }
  }
}
```

Check your build: `sing-box version` lists build tags.

## Install (systemd)

```sh
sudo useradd --system --home /var/lib/vireon-agent vireon-agent
sudo install -d -o vireon-agent -g vireon-agent /var/lib/vireon-agent
sudo install -m 0755 agent/vireon_agent.py /opt/vireon/vireon_agent.py
sudo install -m 0644 agent/vireon-agent.service /etc/systemd/system/
sudo install -m 0600 agent/vireon-agent.env.example /etc/vireon-agent.env
sudoedit /etc/vireon-agent.env        # panel URL + token file path, etc.
# Ingest token: panel → Connections → "Core telemetry token" (shown once)
printf '%s' '<token>' | sudo tee /etc/vireon-agent.token >/dev/null
sudo chmod 600 /etc/vireon-agent.token
sudo systemctl daemon-reload
sudo systemctl enable --now vireon-agent
journalctl -u vireon-agent -f
```

Token handling: prefer `VIREON_INGEST_TOKEN_FILE` (mode 600) over the
env var; the token is sent only in the `x-vireon-ingest-token` header
to the configured panel URL, redirects are not followed, and it is
never logged (`--check-config` prints a redacted config). Rotating the
token in the panel invalidates the old one immediately: update the
file and restart the agent; deltas accumulated meanwhile are kept in
the outbox and delivered after the fix. Same for the Clash secret
(`VIREON_CLASH_SECRET_FILE`).

No systemd (e.g. a sandbox/container): run
`python3 vireon_agent.py` under your supervisor/startup script with
the same env vars and a persistent `VIREON_STATE_FILE` path.
`--once` runs a single cycle (cron-style / smoke test).

## Environment variables

| variable | default | meaning |
|---|---|---|
| `VIREON_PANEL_URL` | *(required)* | Panel base URL, e.g. `http://127.0.0.1:8080` (path prefix allowed) |
| `VIREON_INGEST_TOKEN_FILE` / `VIREON_INGEST_TOKEN` | *(one required)* | Telemetry ingest token (file preferred) |
| `VIREON_CLASH_URL` | `http://127.0.0.1:9090` | Clash API base URL; empty disables Clash polling |
| `VIREON_CLASH_SECRET_FILE` / `VIREON_CLASH_SECRET` | — | Clash API bearer secret |
| `VIREON_V2RAY_STATS_ADDR` | — | V2Ray stats gRPC `host:port`; empty disables |
| `VIREON_SUDOKU_URL` | — | Sudoku sidecar controller base URL (e.g. `http://127.0.0.1:19090`); empty disables Sudoku polling — **without it Sudoku traffic is not counted** |
| `VIREON_SUDOKU_SECRET_FILE` / `VIREON_SUDOKU_SECRET` | — | Sudoku controller Bearer secret (file preferred) |
| `VIREON_TRAFFIC_SOURCE` | `auto` | `auto` (V2Ray if configured, else Clash), `clash`, or `v2ray`. Traffic always comes from exactly one source — never both. In `auto`+V2Ray, a stats outage defers deltas instead of falling back to Clash (which would double-count). |
| `VIREON_INBOUND_USER_MAP` | — | `tag=username,...` or JSON object |
| `VIREON_USERNAME_MAP` | — | Rename core usernames to AZARAKHSH usernames, same format |
| `VIREON_SPEED_POLICE` | `1` | Token-bucket speed-limit policing via Clash connection close (see docs/TELEMETRY.md) |
| `VIREON_TC_INTERFACE` | — | Kernel WG/TUN interface for tc/HTB per-peer shaping (root + iproute2) |
| `VIREON_TC_USER_IPS` | — | `username=peer-ip,...` for tc shaping |
| `VIREON_POLL_SECONDS` | `20` | Poll/report interval (2–600) |
| `VIREON_HTTP_TIMEOUT` | `10` | Per-request timeout |
| `VIREON_STATE_FILE` | `/var/lib/vireon-agent/state.json` | Counters+outbox; empty = memory only (restart loses pending deltas) |
| `VIREON_MAX_BACKOFF_SECONDS` | `300` | Panel retry backoff cap |
| `VIREON_MAX_OUTBOX_ENTRIES` | `20000` | Outbox cap (oldest ended dropped first) |
| `VIREON_PANEL_TLS_INSECURE` | — | `1` disables panel TLS verification (avoid) |
| `VIREON_LOG_LEVEL` | `INFO` | `DEBUG` logs per-cycle summaries |

Logs go to stderr (journald under systemd) and never contain the
token/secret or destination hosts/IPs.

## Tests

Mock Clash API + mock panel + mock V2Ray gRPC server, no core needed:

```sh
python3 -m unittest discover -s agent/tests -v
```
