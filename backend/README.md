# Vireon Backend

Rust single binary: Axum + Tokio + SQLx (SQLite, WAL) + Serde + Tracing.
Migrations live in `../migrations` and are embedded via `sqlx::migrate!`.

## Run (deployment only)

```sh
cargo build --release
VIREON_DB=/var/lib/vireon/vireon.db \
VIREON_BACKUP_DIR=/var/lib/vireon/backups \
VIREON_BIND=127.0.0.1:8080 \
VIREON_STATIC_DIR=/opt/vireon/frontend/dist \
./target/release/vireon
```

Env: `VIREON_DB` (default `vireon.db`), `VIREON_BACKUP_DIR` (default `backups`),
`VIREON_BIND` (default `127.0.0.1:8080`), `VIREON_STATIC_DIR` (optional; unset =
API-only, set = serve built frontend with SPA index fallback).

## Auth

- First run: `POST /api/auth/setup` creates the admin (only while no admin
  exists, otherwise 409) and logs in.
- Argon2id password hashing; server-side sessions; cookie `vireon_session`
  is `HttpOnly; SameSite=Lax`; only the SHA-256 hash of the session token is
  stored. Session TTL 7 days.
- Mutations (POST/PUT/PATCH/DELETE on protected routes) require header
  `X-CSRF-Token` with the `csrf_token` returned by setup/login/`GET /api/auth/me`.
- Login rate limit: 5 failures per username per 5 minutes → 429.

## API

Public:
- `GET  /api/health` — `{status, database, uptime_seconds}`
- `GET  /api/auth/status` — `{setup_required, authenticated}`
- `POST /api/auth/setup` `{username,password}` — first-run admin creation
- `POST /api/auth/login` `{username,password}`
- `GET  /sub/:token` — base64 config lines + `Subscription-Userinfo:
  upload=..; download=..; total=..; expire=..` header (403 + header when the
  user is disabled/expired/volume-exceeded, 404 when revoked/unknown)
- `GET  /api/sub/:token/info` — public JSON usage/status

Protected (session cookie; CSRF on mutations):
- `GET  /api/auth/me`, `POST /api/auth/logout`
- `GET  /api/dashboard` — user counts (total/enabled/disabled/expired),
  traffic sums, backup count, recent audit events, server stats
- `GET  /api/users?search=&enabled=&status=&limit=&offset=`
- `POST /api/users` `{username, note?, days?, expires_at?, volume_gb?,
  volume_limit_bytes?, enabled?}` — creates credentials for all 7 protocols
  and returns the one-time `subscription_token`/`subscription_url`
- `GET  /api/users/:id` — detail incl. protocol list + subscription status
- `PUT|PATCH /api/users/:id` `{note?, enabled?, expires_at?, volume_gb?,
  volume_limit_bytes?}` (`volume_limit_bytes: 0` = unlimited)
- `DELETE /api/users/:id`
- `POST /api/users/:id/enable` · `/disable` · `/extend {days}` ·
  `/add-volume {gb}` · `/reset-usage`
- `POST /api/users/bulk` `{action: enable|disable|delete, ids: [...]}`
- `GET  /api/users/:id/links` — per-protocol client links
- `GET  /api/users/:id/subscription` — status (never the token)
- `POST /api/users/:id/subscription/rotate` — new token, shown once
- `POST /api/users/:id/subscription/revoke`
- `GET  /api/protocols` — adapters, ports, services
- `GET  /api/protocols/:protocol/server-config` — generated server config
  (sing-box inbound shape; generic shape for MTProto; WG private key masked)
- `POST /api/protocols/validate` `{protocol, link?, config?}` — structural check
- `POST /api/protocols/:protocol/service` `{action, dry_run?}` — allowlisted
  `systemctl` argv only (start/stop/restart/status/is-active on
  vireon-singbox/vireon-hysteria2/vireon-wireguard/vireon-mtproto), exec
  without shell; `dry_run: true` returns the argv without running it
- `GET  /api/servers` · `GET /api/servers/stats` (real /proc CPU/RAM/disk/
  uptime/load/network) · `GET /api/servers/health`
- `GET  /api/backup` — history; `POST /api/backup` — create (DB copy +
  manifest with SHA-256)
- `POST /api/backup/:id/validate` — hash + `integrity_check` + table check
- `POST /api/backup/:id/restore` — safety snapshot, atomic replace, pool reopen
- `GET  /api/backup/:id/download` · `DELETE /api/backup/:id`
- `GET  /api/settings` — host, per-protocol ports, telegram chat id,
  telegram token **masked** (`telegram_token_set` boolean)
- `PUT  /api/settings` `{host?, ports?: {vless: 443, ...}, telegram_token?,
  telegram_chat_id?}` (omit token = keep, `""` = clear)
- `GET  /api/telegram/status`, `POST /api/telegram/test {text?}`
- `GET  /api/audit?limit=`

Protocols: `vless`, `vmess`, `trojan`, `shadowsocks` (chacha20-ietf-poly1305),
`hysteria2`, `wireguard`, `mtproto`. Client links: `vless://`, `vmess://`
(base64 JSON), `trojan://`, `ss://`, `hysteria2://`, `wireguard://`
(Hiddify-style), `tg://proxy?...`. Subscription tokens and session tokens are
stored only as SHA-256 hashes.

Telegram notify hooks fire on user creation and backup create/restore when a
token + chat id are configured; otherwise they are no-ops.

## Tests

```sh
CARGO_BUILD_JOBS=2 cargo test
```

Unit tests (adapters for all 7 protocols, validation, command allowlist,
/proc parsers, argon2id, masking) + API tests via tower `oneshot`
(auth flow + rate limit, unauthorized/CSRF rejection, user CRUD/bulk,
subscription output/revoke/rotate, settings masking, dashboard counts,
backup→delete→restore roundtrip on a temp DB). No sockets are opened and no
proxy/VPN process is started by the tests.

## Known gaps

- Protocol adapters generate + structurally validate configs only; live
  protocol validation needs an owner-approved test server.
- Traffic accounting ingestion (upload/download counters) is stored and
  reported but no collector from sing-box stats API is wired yet.
- Expiry/volume enforcement is reflected in subscription responses and user
  status; pushing config changes to running services is the installer's /
  service layer's job on a real deployment.
- WireGuard per-user addresses are `10.66.x.y/32` derived from user id
  (collides after ~63k users — fine for the ~100-user target).
