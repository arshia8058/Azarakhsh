# AZARAKHSH core telemetry — agent contract

Stage 3. The panel does **not** run or probe a proxy core itself.
A small **core agent** next to sing-box/xray reports connections to the
panel; the panel accounts usage, derives online status, enforces
device limits and user lifecycle, and returns a disconnect list.
Nothing is invented: app/device/country stay empty unless the agent
supplies real data.

## Token

Owner/admin rotates the ingest token in the panel
(Connections page → “Core telemetry token”, or
`POST /api/telemetry/token/rotate`). The token is shown **once**;
only its SHA-256 hash is stored. The agent sends it on every request:

```
x-vireon-ingest-token: <token>
```

Wrong/missing token, or no token configured → `401`.
`GET /api/telemetry/status` (owner/admin) reports
`token_configured` and `last_ingest_at` — never the token.

## Ingest: `POST /api/telemetry/ingest`

Body: `{"report_id": "<id>", "connections": [ ... ]}` (max 5000 per
report). Report every ~15–30s. `report_id` is the idempotency id:
generate one per report and retry an ambiguous failure with the
**same id and same payload** — the panel returns the stored outcome
with `"duplicate": true` and does not re-apply byte deltas. The same
id with a different payload is a `409`. Ids are retained 30 days.
Each connection:

| field | required | meaning |
|---|---|---|
| `external_id` | yes | stable unique id for this connection (core's connection id / uuid). Reusing an id for a different user is rejected. |
| `username` | yes | AZARAKHSH username. Unknown usernames are counted in `rejected`/`rejected_usernames`; **no user is created** from telemetry. |
| `ip` | no | client source IP (must parse as an IP if present). |
| `protocol` | no | e.g. `vless`, `trojan`, `shadowsocks`, `wireguard`, `mtproto`. |
| `app` | no | client app name **only if the core really knows it**. |
| `device` | no | stable device id **only if the core really knows it**; used for the device limit, else source IP is the device key. |
| `started_at` | no | epoch seconds the connection started. |
| `last_seen_at` | no | epoch seconds of latest activity (default: server now). |
| `upload_delta` / `download_delta` | no (0) | **bytes since the previous report for this connection — deltas, never totals.** Each delta is applied exactly once to the user total, `traffic_daily`, and the connection row. Retry a lost/ambiguous report verbatim with its `report_id`; the panel deduplicates it. |
| `ended` | no (false) | true when the connection has closed (final deltas included). |

Response:

```json
{
  "ok": true, "accepted": 3, "rejected": 1,
  "rejected_usernames": ["ghost"],
  "disconnect": [
    {"connection_id": 12, "external_id": "a2", "username": "alice", "reason": "device_limit"},
    {"connection_id": 13, "external_id": "g1", "username": "gone", "reason": "expired"}
  ],
  "server_time": 1766000000
}
```

`disconnect` lists **all** not-ended connections that must be closed,
not only ones in this report. Reasons, in precedence order:
`user_deleted` → `admin_requested` (panel disconnect button) →
`disabled` → `not_started` → `expired` → `volume_exceeded` →
`device_limit` (distinct device/IP count above the user's
`device_limit`; the **newest** devices are excess, older devices stay).
Each entry carries `disconnect_status`: `pending`, or `failed` when a
previous attempt was reported failed (it stays listed for retry).

### Block / disable / disconnect / delete semantics

- **Block** (expired, volume exceeded, not started) and **disable**
  (`enabled=0`) enqueue a disconnect for every live connection of the
  user with that reason. If the block lifts or the user is re-enabled
  before the agent acks, the pending block/disable disconnect is
  cancelled.
- **Disconnect** (panel button) targets one connection
  (`admin_requested`) and is *not* cancelled by re-enabling the user.
- **Delete** removes the user and leaves a **tombstone**: live
  connections remain listed with a pending `user_deleted` disconnect,
  the ingest response carries `tombstones: [{username, deleted_at,
  status: "pending"}]`, and a deleted user who keeps connecting is
  tracked as a tombstoned connection instead of being rejected. The
  tombstone clears when every tombstoned connection is acked/ended,
  or when the agent explicitly acks the username (below).
- Lifecycle per connection: `disconnect_status` is
  `none → pending → acked`, or `pending → failed` (agent-reported,
  with `disconnect_last_error`/`disconnect_attempts` visible in the
  connections API/UI).

## Ack: `POST /api/telemetry/ack`

After actually closing connections, confirm:

```json
{"external_ids": ["a2", "g1"]}
```

(`{"acks": [{"external_id": "a2"}]}` is also accepted.) A failed
attempt is reported as
`{"acks": [{"external_id": "a2", "status": "failed", "error": "..."}]}`
(or `failed_external_ids: [...]`): the connection stays live with
`disconnect_status: "failed"` and is retried on the next ingest.
Tombstones are acked with `{"tombstone_usernames": ["gone"]}` once
the core no longer serves that user. Ack bodies also accept a
`report_id` with the same idempotency contract as ingest.
Response: `{"ok": true, "acked": 2, "failed": 0, "unknown": 0,
"tombstones_acked": 0, "duplicate": false}`. Acked connections become
`ended` with `disconnect_status: "acked"`. Sending `ended: true` in
ingest also closes a connection (and acks a pending disconnect).
Until the agent acks, the panel shows the disconnect as *pending* —
it is **not** an instant kill by the panel.

## Panel APIs (session auth)

- `GET /api/connections?status=active|ended|disconnect_pending|disconnect_failed|disconnect_acked|tombstone|all&search=&limit=&offset=`
  — owner/admin: all; operator: own users only (including tombstones
  of their deleted users); viewer: **denied** (IPs/devices are
  sensitive). Responses carry `generated_at`, `last_ingest_at` and
  `ingest_stale` (agent silent > 180s) plus `agent_state`, the honest
  cause: `not_setup` (no ingest token exists — agent never launched/
  configured), `never_reported` (token exists, no report ever arrived),
  `stale` (reported before, now silent > 180s), `fresh`. Dashboard and
  user list carry the same freshness fields, and the UI auto-refreshes
  every 30s and shows the specific cause — never a generic "stale data"
  label that reads as outdated cores. Per-core versions on the
  dashboard/diagnostics come from `core_version` in `POST
  /api/sync-status` (probed from the binary by the sync script, e.g.
  `sing-box version`); until reported they show as not reported.
- `GET /api/logs?level=INFO|WARN|ERROR|CRITICAL&protocol=&user=&service=&q=`
  — structured application log (request log + auth/quota/disconnect/
  telegram/telemetry events), owner/admin only. Secrets (Telegram bot
  tokens, bearer tokens, `token=`/`password=` pairs, subscription
  tokens in paths) are redacted before storage.
- `GET /api/users/{id}/connections` — history, same scoping.
- `POST /api/connections/{id}/disconnect` — owner/admin/operator-own.
  Sets `disconnect_requested_at`; the agent receives it on its next
  ingest and must ack.
- User list/detail carry `online` (last seen ≤ 120s),
  `active_connections`, `distinct_devices`, `last_seen_at`,
  `last_ip` (masked for viewer), `last_protocol`.
- Dashboard carries scoped `online_users` / `active_connections`.

## Capability matrix — what the core must supply

| capability | sing-box | xray | notes |
|---|---|---|---|
| per-user traffic counters | V2Ray API stats (`user>>>name>>>traffic>>>uplink/downlink`, gRPC; only in `with_v2ray_api` builds, not official binaries; only `stats.users` counted) or per-connection Clash totals when the connection can be mapped to a user | stats API (`-api` / `StatsService`) | agent converts counter diffs to deltas; counter reset on core restart must be handled agent-side (count bytes since reset, never send negative). |
| live connections w/ user + source IP | Clash API `/connections` (id, cumulative upload/download, start, metadata: `type`="inboundType/inboundTag", sourceIP) — **stock sing-box does not expose the authenticated user in this JSON** | access log parsing, or API `GetStats` has no connection list | Username mapping needs a build emitting `metadata.user`, per-user inbound tags, or V2Ray stats (accounting only, synthetic `stats:<username>` entries). Unmapped connections are not reported. Behind nginx/WS, sourceIP is loopback. xray connection-level data generally needs log parsing; do not fabricate. |
| connection start/end | Clash API snapshots diffed agent-side | log lines | `external_id` = core connection id when available, else agent-generated uuid per observed flow. |
| app / device name | not provided by the core | not provided | leave `app`/`device` null unless another real source (e.g. WireGuard peer name, MTProto client info) supplies it. Device limit then keys on source IP — NAT/shared IPs count as one device; this is documented, not hidden. |
| disconnect a live connection | Clash API `DELETE /connections/{id}` | no direct per-connection kill in stock xray | for xray the agent can only block at next auth / restart inbound; ack only when actually closed. |
| country/geo of client IP | not provided | not provided | panel never guesses; a GeoIP lookup would be a separate, cached, overridable feature. |

Hysteria2 is gated (default off/unverified); when enabled it is a
sing-box inbound (`hysteria2-in`) in core_config with stats
users/inbound included, so the same counters apply. It is not
phone-verified yet.

Reference agent: [`agent/`](../agent/README.md) — single-file Python
stdlib agent (Clash polling + optional V2Ray stats gRPC, persisted
outbox, disconnect verify-then-ack). MTProto (mtg) is a separate
process and is not covered by it; WireGuard endpoint flows in the
Clash API are unverified.

## Monitoring (Stage 4) notes

- `GET /api/server/resources/history?hours=24` — samples are taken on
  dashboard/server requests, throttled to ≥30s, kept 30 days.
  CPU/memory prefer cgroup v2 (`/sys/fs/cgroup`) when a real limit is
  present, else `/proc`; the `source` field says which.
- Live network rate is the `/proc/net/dev` counter delta vs the
  previous sample; `null` until two samples exist or after a counter
  reset — never guessed.
- TLS expiry: set `tls_cert_path` in Settings. The panel parses it
  with the `openssl` CLI when available; missing file/openssl →
  `status: "unknown"`, `days_left: null`. Alert when < 14 days.
- `GET /api/server/logs?lines=&q=&level=` — substring + level
  filtering of the panel log *file* tail (legacy). The structured
  log above (`/api/logs`) is what the Server page uses.


## Speed limits (per-user upload/download)

Panel users carry `speed_limit_up_kbps` / `speed_limit_down_kbps`
(0 = unlimited; UI/API also accept fractional Mbps). **sing-box has
no native per-user rate limit** (only Hysteria2 inbound
`up_mbps`/`down_mbps`, which are global Brutal rates for that
inbound, not per-user limits), so
enforcement is agent-side and reported honestly:

- Ingest response carries `speed_limits: [{username, up_kbps,
  down_kbps}]` for enabled limited users.
- Ingest request may carry `enforcement: {mode, enforced_users[],
  unenforced_users[], detail}`. The panel stores it with a timestamp;
  user JSON `speed_enforcement` is `unlimited` | `active` |
  `not_enforced` | `unknown` (no report, or report older than 300s).
  The UI shows not-enforced/unknown in amber — a limit is never
  displayed as active unless the agent says it enforces it.

Agent modes:

| mode | mechanism | works for | does not work for |
|---|---|---|---|
| `police` (default) | token bucket per user/direction from observed deltas; over-budget users' live Clash connections are closed and new ones closed while in debt, capping the average rate. Burst allowance max(128 KiB, 5s of rate); smaller `VIREON_POLL_SECONDS` (e.g. 5) tightens bursts | VLESS/VMess/Trojan/Shadowsocks when connections are user-mappable (`metadata.user` build or per-user inbound map) | shared inbounds on stock sing-box (user unidentifiable → reported `not_enforced`); MTProto (separate process); WireGuard endpoint flows not exposed per-user in Clash |
| `tc` (opt-in) | HTB shaping per peer IP: egress on `VIREON_TC_INTERFACE` = download, ingress via ifb0 = upload; needs root + iproute2 | kernel WireGuard / TUN with known peer IPs (`VIREON_TC_USER_IPS`) | sing-box userspace WireGuard endpoint (no kernel interface), WS/TLS proxy flows behind nginx, Altare sandbox (no root/net admin) |

On the Altare sandbox (shared inbounds, stock sing-box Clash API,
no root) speed limits are therefore stored and shown, but reported
`not_enforced` until connections become user-mappable (per-user
inbounds or a `metadata.user` core build) — the panel says so
instead of pretending.
