# AZARAKHSH Architecture

Independent VPN/Proxy management panel, built from scratch. No code or database copied from Arshia-Panel or any other panel.

## Stack
- Backend: Rust, Axum, Tokio, SQLx (SQLite, WAL), Serde, Tracing. Single binary `vireon`.
- Frontend: React + TypeScript + Tailwind CSS (Vite build only; Node is never a backend runtime). Built assets are embedded/served by the Rust binary from a static dir.
- Database: SQLite with WAL, SQLx migrations, backup/restore with validation.
- Target: Ubuntu 22.04/24.04, systemd, 1 CPU / 1 GB RAM / ~100 users.

## Modules (backend/src)
- `api/` REST routes (JSON), `auth/` argon2 password hash, server-side sessions, CSRF, rate limiting
- `users/` user CRUD, expiry/volume/usage, bulk ops
- `subscriptions/` per-user token link, rotate/revoke, base64 output, usage headers
- `protocols/` one adapter per protocol: VLESS, VMess, Trojan, Shadowsocks (sing-box/Xray config generation via inbounds), WireGuard, MTProto, Sudoku, and gated Hysteria2 (default off/unverified, links withheld until a real phone test). Adapters generate + validate configs and manage services through a safe command layer (fixed argv, never shell strings from user input).
- `servers/` real /proc CPU/RAM/disk/uptime/network stats, service status, logs, health
- `backup/` snapshot DB+config, validate (integrity_check + manifest), restore atomically, history
- `telegram/` Bot API notifications (user created, expiry, volume end, service failure, backup) + limited commands; token stored hashed/encrypted at rest in settings with restricted file perms
- `database/` pool, migrations; `middleware/` auth, CSRF, rate limit, audit log, security headers
- `services/` background jobs: expiry/volume enforcement, traffic accounting ingestion, health checks

## Entry architecture (IP Mode / Domain Mode)
See docs/ENTRY.md. IP Mode: one public IPv4 + one entry port, path-routed
ws/xhttp/httpupgrade/grpc + SS-ws, no domain/DNS/Cloudflare. Domain Mode:
front domain + TLS. Switching never rewrites existing inbound rows.
Port Manager: GET /api/inbounds/ports -> port_manager (protected SSH/panel,
shared entry inbounds, own-port inbounds, conflicts, sharing verdicts).

## Security rules
- Argon2id password hashing; session cookies HttpOnly+SameSite, CSRF token on mutations.
- All SQL parameterized via SQLx. Input validation on every DTO. Audit log for admin actions.
- No raw user input into shell: system commands are fixed argv arrays from an allowlist.
- Secrets never returned by API after creation; subscription tokens stored hashed, shown once on rotate.
- Rate limiting on login and subscription endpoints.

## Protocol honesty
Adapters generate standards-compliant configs and validate them structurally. Real end-to-end protocol validation requires an owner-approved test server; it is NOT performed on the build VM and mock/unit tests are never claimed as real protocol proof.

## Data model (core tables)
admins, sessions, users, user_protocols (per-user credentials per protocol), subscriptions, traffic_daily, audit_log, settings, backups, events.
