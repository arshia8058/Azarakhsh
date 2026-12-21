# Vireon core telemetry — agent contract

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

Body: `{"connections": [ ... ]}` (max 5000 per report). Report every
~15–30s. Each connection:

| field | required | meaning |
|---|---|---|
| `external_id` | yes | stable unique id for this connection (core's connection id / uuid). Reusing an id for a different user is rejected. |
| `username` | yes | Vireon username. Unknown usernames are counted in `rejected`/`rejected_usernames`; **no user is created** from telemetry. |
| `ip` | no | client source IP (must parse as an IP if present). |
| `protocol` | no | e.g. `vless`, `trojan`, `shadowsocks`, `wireguard`, `mtproto`. |
| `app` | no | client app name **only if the core really knows it**. |
| `device` | no | stable device id **only if the core really knows it**; used for the device limit, else source IP is the device key. |
| `started_at` | no | epoch seconds the connection started. |
| `last_seen_at` | no | epoch seconds of latest activity (default: server now). |
| `upload_delta` / `download_delta` | no (0) | **bytes since the previous report for this connection — deltas, never totals.** Each delta is applied exactly once to the user total, `traffic_daily`, and the connection row. If a report is lost, resend the same deltas only if you are sure it was not applied; the panel cannot deduplicate deltas. |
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
`admin_requested` (panel disconnect button) → `disabled` →
`not_started` → `expired` → `volume_exceeded` → `device_limit`
(distinct device/IP count above the user's `device_limit`; the
**newest** devices are excess, older devices stay).

## Ack: `POST /api/telemetry/ack`

After actually closing connections, confirm:

```json
{"external_ids": ["a2", "g1"]}
```

(`{"acks": [{"external_id": "a2"}]}` is also accepted.)
Response: `{"ok": true, "acked": 2, "unknown": 0}`. Acked connections
become `ended`. Sending `ended: true` in ingest also closes a
connection. Until the agent acks, the panel shows the disconnect as
*requested* — it is **not** an instant kill by the panel.

## Panel APIs (session auth)

- `GET /api/connections?status=active|ended|disconnect_requested|all&search=&limit=&offset=`
  — owner/admin: all; operator: own users only; viewer: **denied**
  (IPs/devices are sensitive).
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

Hysteria2 and OpenVPN were removed by the owner and stay removed;
they are not part of this contract.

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
  (`error|warn|info|debug|trace`) filtering of the panel log tail.


## Speed limits (per-user upload/download)

Panel users carry `speed_limit_up_kbps` / `speed_limit_down_kbps`
(0 = unlimited; UI/API also accept fractional Mbps). **sing-box has
no native per-user rate limit** (only Hysteria2 inbound
`up_mbps`/`down_mbps`, and Hysteria2 was removed from Vireon), so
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
