# Cloudflare front for httpupgrade / gRPC / xhttp

Measured on Altare (2026-12-21): the `go.altare.global` HTTPS ingress
only passes WebSocket-style traffic. Externally, VLESS httpupgrade
gets `400`, gRPC gets `403`, and xhttp requests never reach nginx,
while ws / SS-WS work. A custom domain on Altare uses the same
ingress, so it does not change this.

Route that bypasses it: **Cloudflare Tunnel** (`cloudflared`) running
in the sandbox, dialing out to Cloudflare, with a hostname on the
owner's own Cloudflare zone (e.g. `vireon.example.com`). Traffic then
never touches the Altare ingress.

| transport | via named tunnel (own domain) | notes |
|---|---|---|
| ws / SS-WS | works | 101 upgrade passed through |
| httpupgrade | works | same upgrade handshake as ws; needs recent Xray client/server builds |
| xhttp | works, `packet-up` only | stream-up/stream-one need a streaming request body Cloudflare buffers; quick tunnels (`trycloudflare.com`) buffer small writes and break xhttp — use a named tunnel |
| gRPC | conditional | enable **Network → gRPC** on the zone; origin must be `https://` with `http2Origin: true` (cloudflared only speaks h2 to TLS origins); tunnel transport `http2`, not QUIC (QUIC drops trailers). VLESS gRPC is a long-lived stream, but verify with a real client before promising it |

## Setup (owner approval required — account changes)

1. Cloudflare dashboard → Zero Trust → Networks → Tunnels → create a
   tunnel, copy its token. Add public hostname
   `vireon.<zone>` → service `https://127.0.0.1:25168`
   (the sandbox nginx TLS listener), originRequest
   `http2Origin: true`, `noTLSVerify: true` (self-signed local cert)
   or point at the plain HTTP listener for ws/httpupgrade/xhttp and
   use a separate hostname/rule for gRPC with the https origin.
2. Zone → Network → enable **gRPC**.
3. In the sandbox startup: run
   `cloudflared tunnel --no-autoupdate --protocol http2 run --token <token>`
   and set panel env `VIREON_FRONT_DOMAIN=vireon.<zone>`
   (`VIREON_FRONT_PORT` unset = 443, the CDN/tunnel front).
   With the one-command installer this is wired for you:
   `--panel-domain <panel> --front-domain vireon.<zone>
   --direct-host <server IP>` generates a dedicated nginx front
   block on `127.0.0.1:18081` (generated routes + 404, no panel),
   writes `CLOUDFLARED.md` guidance, and starts cloudflared
   automatically when a token file exists
   (`<install-dir>/cloudflared.token`, mode 600, token passed via
   `TUNNEL_TOKEN` env) and the binary is at
   `<install-dir>/cores/cloudflared` or on PATH. Point the tunnel
   public hostname at `http://127.0.0.1:18081`. The watcher also
   restarts a dead cloudflared/core. If `VIREON_FRONT_DOMAIN` is
   empty, the panel `entry_domain` setting is the effective front
   domain for links, nginx route metadata and inbound host/SNI
   (env wins when both are set).
4. Restart the panel: domain inbounds are backfilled to the front
   domain (public_host/host/sni), xhttp switches to `packet-up` in
   both the xray sidecar config and subscription links.
5. Refresh subscriptions; verify each transport with a real client
   download, not just ping.

Removing `VIREON_FRONT_DOMAIN` and restarting does not rewrite the
backfilled hosts; edit inbounds back if reverting. Changing the
panel `entry_domain` setting (with no env front) does rewrite
domain-inbound host/sni/public_host and nginx routes immediately;
clearing it reverts them to the panel-domain fallback.

## Direct front (allocated port, no CDN)

When clients can reach an allocated port directly (forwarded to the
nginx TLS listener), set `VIREON_FRONT_DOMAIN=<domain>` and
`VIREON_FRONT_PORT=<allocated port>` (e.g. `25235`). Subscription
links, speed-test targets, nginx route metadata and the panel UI
then use `domain:<port>` instead of `:443`. The xhttp link stays
`mode=auto`, but `sync_xray.py` installs the behind-nginx sidecar
inbound as mode `packet-up` with empty host (the front-domain host
mismatched the Host nginx forwards and xray answered 404, measured
2026-12-22); an auto-mode Xray client over TLS selects packet-up,
so link and server agree.
The nginx listener on that port must terminate TLS for the front
domain (SNI/Host in links are the front domain) with ALPN `h2`
available for grpc/xhttp and `http/1.1` for ws/httpupgrade.
Use `installer/nginx-front.conf.example` as the server block: it
includes the panel-generated `vireon-routes.conf` (the single source
of truth for inbound locations, regenerated for every enabled domain
inbound) and a decoy `location /` fallback, with unknown-SNI
handshakes rejected. Do **not** add static per-inbound locations to
the front block: duplicates make nginx reject the config, and a
static set silently goes stale — measured live 2026-12-22, newly
created vmess/trojan transports had no static route, fell through to
the decoy and showed no ping. Generated grpc/xhttp locations are
prefix matches (clients append `/<serviceName>/Tun` / xhttp session
sub-paths); an exact `location =` never matches those requests.

MTProto can share this same front port (mode B, live fix
2026-12-22): the primary allocated port does not pass raw TCP, so
mtg on its own port was unreachable. An nginx stream server
(`installer/nginx-front-stream.conf.example`, included from
`stream {}`, never `http {}`) owns the public front port with
`ssl_preread` and splits by SNI — MTProto FakeTLS SNI
(`proto_mtproto_sni`) to mtg on loopback, default to the HTTPS front
blocks moved to a loopback-only listen (example `127.0.0.1:25236`).
No PROXY protocol: mtg rejects it. Set `proto_mtproto_host` = front
domain and `port_mtproto` = front port so `tg://proxy` subscription
links use the front (shared secret unchanged), and override the
generated mtg `bind-to` to the loopback mtg port. At 2026-12-22 the
front configs were verified through the split and the mtg branch via
its TLS-fronting certificate; the authenticated FakeTLS handshake
was not yet phone-verified.

## Front hostname must not expose the panel

The generated nginx routes contain only the inbound paths
(`/api/v1/<random>` for new inbounds). The front server block /
tunnel origin must include only those routes plus a decoy/`404`
fallback for everything else (`/`, panel, admin/API paths) — never
proxy the panel through the front hostname. Point the tunnel/direct
listener at a dedicated server block for the front domain, not the
panel's (`installer/nginx-front.conf.example`).
