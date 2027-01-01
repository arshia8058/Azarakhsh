//! Inbounds: professional-panel style CRUD. Multiple inbounds per
//! protocol with transport tcp/ws/grpc/httpupgrade/xhttp and security
//! none/tls/reality. Enabled inbounds drive subscription links for
//! vless/vmess/trojan/shadowsocks and the generated core config
//! (sing-box, or xray for xhttp/reality).
use crate::{audit, auth::AdminCtx, geo, protocols, secrets, settings, ApiError, ApiResult};
use axum::{extract::{Path, Query, State}, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::{BTreeSet, HashMap};

// Hysteria2 is deliberately NOT here: it is a gated protocol
// setting (like WireGuard/MTProto/Sudoku), not inbound CRUD. Its
// sing-box inbound is emitted by core_config when enabled.
pub const INBOUND_PROTOCOLS: [&str; 4] = ["vless", "vmess", "trojan", "shadowsocks"];
pub const TRANSPORTS: [&str; 5] = ["tcp", "ws", "grpc", "httpupgrade", "xhttp"];
pub const SECURITIES: [&str; 3] = ["none", "tls", "reality"];

#[derive(Debug, Clone)]
pub struct Inbound {
    pub id: i64, pub tag: String, pub name: String, pub protocol: String,
    pub transport: String, pub security: String, pub port: i64,
    pub path: String, pub host: String, pub sni: String, pub enabled: bool,
    pub extra: Value,
}
impl Inbound {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Self {
        Self { id: r.get("id"), tag: r.get("tag"), name: r.get("name"),
            protocol: r.get("protocol"), transport: r.get("transport"),
            security: r.get("security"), port: r.get("port"), path: r.get("path"),
            host: r.get("host"), sni: r.get("sni"),
            enabled: r.get::<i64, _>("enabled") != 0,
            extra: serde_json::from_str(&r.get::<String, _>("extra_json")).unwrap_or(json!({})) }
    }
    pub fn to_json(&self) -> Value {
        // Never leak reality private key to the panel API.
        let mut extra = self.extra.clone();
        if let Some(o) = extra.as_object_mut() {
            if o.contains_key("reality_private_key") { o["reality_private_key"] = json!("***"); }
        }
        json!({"id": self.id, "tag": self.tag, "name": self.name,
            "protocol": self.protocol, "transport": self.transport,
            "security": self.security, "port": self.port, "path": self.path,
            "host": self.host, "sni": self.sni, "enabled": self.enabled,
            "extra": extra})
    }
    fn extra_str(&self, k: &str) -> &str {
        self.extra.get(k).and_then(|v| v.as_str()).unwrap_or("")
    }
    /// Reality private key, decrypted for core config generation.
    /// Absent = empty; encrypted-but-undecryptable = clear error.
    fn reality_private_key(&self) -> Result<String, String> {
        secrets::decrypt_secret(self.extra_str("reality_private_key"))
            .map_err(|e| format!("inbound {} reality_private_key: {e}", self.tag))
    }
}

/// Encrypt `reality_private_key` inside extra_json before storage
/// (no-op without a server key, or when already encrypted/absent).
fn encrypt_extra_secrets(extra: &Value) -> ApiResult<Value> {
    let mut extra = extra.clone();
    if let Some(v) = extra.get("reality_private_key")
        .and_then(|v| v.as_str()).map(|v| v.to_string()) {
        if !v.is_empty() && v != "***" {
            extra["reality_private_key"] = json!(
                secrets::encrypt_secret(&v).map_err(ApiError::internal)?);
        }
    }
    Ok(extra)
}

pub async fn list_inbounds(pool: &SqlitePool) -> Vec<Inbound> {
    sqlx::query("SELECT * FROM inbounds ORDER BY id").fetch_all(pool).await
        .unwrap_or_default().iter().map(Inbound::from_row).collect()
}

/// Seed default inbounds from legacy protocol settings on first run
/// (SS enabled). Existing deployments keep their host/port/path.
/// Iran fallback: direct SS TCP to IP:port is blocked/no-response on
/// some ISPs while the front domain (VLESS/VMess/Trojan WS) works.
/// Ensure an additional SS-over-WebSocket+TLS inbound exists so every
/// subscription carries BOTH "Shadowsocks" (direct) and
/// "Shadowsocks WS" (front domain, neutral /api/v1/<random> path,
/// v2ray-plugin).
/// The WS side MUST be terminated by the real v2ray-plugin in
/// server mode (scripts/ss_ws_server.sh; nginx <path> ->
/// 127.0.0.1:11005 -> direct SS inbound). sing-box has no
/// v2ray-plugin server and its shadowsocks inbound rejects a
/// `transport` field outright (verified sing-box 1.14.10:
/// "unknown field transport"), so there is no sing-box SS+WS
/// inbound to generate. A plain WebSocket frame pump is NOT a
/// substitute: v2ray-plugin clients speak v2ray mux framing
/// inside the WS stream, and pumping those frames raw into the
/// SS inbound corrupts the AEAD stream (chacha20poly1305 auth
/// failure, config pings but carries no traffic). Bridge
/// inbounds are excluded from the generated core config and
/// reported under "bridges" with kind/upstream for host tooling.

/// Client-facing port of the domain/front endpoint:
/// VIREON_FRONT_PORT, default 443. 443 = CDN/tunnel front (or the
/// panel domain HTTPS ingress); any other value = a direct front
/// (e.g. an allocated port forwarded to the nginx TLS listener),
/// so links dial domain:<that port>. Invalid values fall back to
/// 443 rather than emitting unusable links.
pub fn parse_front_port(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|p| (1..=65535).contains(p)).unwrap_or(443)
}
pub fn front_port() -> i64 {
    parse_front_port(std::env::var("VIREON_FRONT_PORT").ok().as_deref())
}
/// True only for a CDN/tunnel front on :443, where xhttp must use
/// packet-up. A direct front (VIREON_FRONT_PORT != 443) talks to
/// nginx/xray without CDN buffering, so xhttp stays auto.
pub fn cdn_front(front_domain: &str, front_port: i64) -> bool {
    !front_domain.is_empty() && front_port == 443
}

/// True when this inbound is served behind the front domain
/// (domain:VIREON_FRONT_PORT, nginx path route -> internal listen
/// port), however it was created. Legacy/manual inbounds often
/// lack extra.mode/public_port (empty public_port in the form,
/// API creates): tls_mode=proxy, the SS-WS bridge flag,
/// public_port=443 or =VIREON_FRONT_PORT (rows written before a
/// front-port change still count), or a domain transport
/// (ws/xhttp/httpupgrade/grpc) + tls + path + domain host on an
/// internal 11001..=11999 port all mean domain topology. A direct
/// allocated-port inbound (e.g. SS ws on 25235 with no domain
/// markers) matches none.
/// IP Mode inbound: self-describing row (extra.mode="ip",
/// public_host=<IPv4>, public_port=<entry port>) served plain-HTTP
/// behind the single entry listener, path-routed like domain mode
/// but with NO domain/TLS/Cloudflare. Existing domain/direct rows
/// are untouched by IP mode.
pub fn is_ip_inbound(ib: &Inbound) -> bool {
    DOMAIN_TRANSPORTS.contains(&ib.transport.as_str())
        && ib.extra_str("mode") == "ip" && !ib.path.is_empty()
}
/// Any path-routed front inbound (domain TLS front or IP entry).
pub fn is_front_inbound(ib: &Inbound) -> bool {
    is_ip_inbound(ib) || is_domain_inbound(ib)
}
pub fn is_domain_inbound_with(ib: &Inbound, front_port: i64) -> bool {
    if !DOMAIN_TRANSPORTS.contains(&ib.transport.as_str()) { return false; }
    if ib.extra_str("mode") == "ip" { return false; }
    if ib.extra_str("mode") == "domain" { return true; }
    if ib.extra.get("bridge").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    if ib.path.is_empty() { return false; }
    if ib.extra_str("tls_mode") == "proxy" { return true; }
    let pp = ib.extra.get("public_port").and_then(|v| v.as_i64());
    if pp == Some(443) || pp == Some(front_port) {
        return true;
    }
    ib.security == "tls"
        && (11001..=11999).contains(&ib.port)
        && !ib.host.is_empty()
        && ib.host.parse::<std::net::IpAddr>().is_err()
}
pub fn is_domain_inbound(ib: &Inbound) -> bool {
    is_domain_inbound_with(ib, front_port())
}

/// Client-facing port: domain inbounds are ALWAYS the front port
/// (VIREON_FRONT_PORT, default 443), never the internal listen
/// port, even when extra.public_port is missing/stale.
pub fn public_port_with(ib: &Inbound, front_port: i64) -> i64 {
    // IP rows carry their own entry port; env front port must never
    // override it (that would silently break IP configs).
    if is_ip_inbound(ib) {
        return ib.extra.get("public_port").and_then(|v| v.as_i64())
            .filter(|p| (1..=65535).contains(p)).unwrap_or(ib.port);
    }
    if is_domain_inbound_with(ib, front_port) { return front_port; }
    ib.extra.get("public_port").and_then(|v| v.as_i64())
        .filter(|p| (1..=65535).contains(p)).unwrap_or(ib.port)
}
pub fn public_port(ib: &Inbound) -> i64 {
    public_port_with(ib, front_port())
}

/// Client-facing host: extra.public_host, else inbound host,
/// else the global host setting.
pub fn public_host<'a>(ib: &'a Inbound, global_host: &'a str) -> &'a str {
    let ph = ib.extra_str("public_host");
    if !ph.is_empty() { ph }
    else if ib.host.is_empty() { global_host } else { &ib.host }
}

/// Client-facing host with the front domain applied: a domain
/// inbound's stored host/public_host may predate the current
/// front (previous server/domain), while links, nginx Host and
/// TLS SNI all use the front. Every consumer (link, bridges,
/// sidecar, nginx routes, speed test) must resolve the same
/// host or the core/bridge validates a Host nobody sends.
pub fn effective_public_host(ib: &Inbound, global_host: &str,
                             front: &str) -> String {
    if is_domain_inbound(ib) && !front.trim().is_empty() {
        front.trim().to_string()
    } else {
        public_host(ib, global_host).to_string()
    }
}

/// SS-WS v2ray-plugin host: exactly what the client link carries
/// (dial domain, or SNI when dialling an IP). The bridge server
/// must be started with this host or it rejects the upgrade.
pub fn ss_ws_plugin_host(ib: &Inbound, global_host: &str,
                         front: &str) -> String {
    let host = effective_public_host(ib, global_host, front);
    let sni = if is_domain_inbound(ib) && !front.trim().is_empty() {
        front.trim().to_string()
    } else { ib.sni.clone() };
    if host.parse::<std::net::IpAddr>().is_ok() && !sni.is_empty() {
        sni
    } else { host }
}

/// Backfill existing domain inbounds (migration 0009 does the same
/// in SQL; this also covers rows created after, and is idempotent):
/// mode=domain, public_port=VIREON_FRONT_PORT, public_host,
/// tls_mode=proxy.
/// Optional CDN/tunnel front domain (e.g. Cloudflare Tunnel on the
/// owner's own domain). The Altare go-domain ingress only passes
/// WebSocket-style traffic (measured: httpupgrade 400, grpc 403,
/// xhttp dropped before nginx), so httpupgrade/grpc/xhttp need a
/// front that forwards them; cloudflared dials out from the sandbox
/// and bypasses the Altare ingress entirely.
pub fn normalize_front_domain(raw: &str) -> String {
    let v = raw.trim().trim_start_matches("https://")
        .trim_start_matches("http://").trim_end_matches('/');
    if v.is_empty() || v.parse::<std::net::IpAddr>().is_ok()
        || !settings::valid_host(v) { String::new() }
    else { v.to_string() }
}

/// Env-only front domain (VIREON_FRONT_DOMAIN). Deployment config
/// wins over the panel setting; see effective_front_domain for the
/// value links/nginx/hosts must actually use.
pub fn front_domain() -> String {
    normalize_front_domain(
        &std::env::var("VIREON_FRONT_DOMAIN").unwrap_or_default())
}

/// Effective front domain: VIREON_FRONT_DOMAIN env when set, else
/// the `entry_domain` panel setting. entry_domain used to be
/// stored/returned but read by nothing, so setting it in the panel
/// changed no link, nginx route host or SNI while the UI implied
/// it was the entry domain. Pure form for tests.
pub fn front_domain_from(env_front: &str, entry_domain: &str) -> String {
    // Panel setting wins: env is installer bootstrap only. Env-first
    // froze links on the install-time (filtered) domain forever.
    let entry = normalize_front_domain(entry_domain);
    if !entry.is_empty() { entry }
    else { normalize_front_domain(env_front) }
}

pub fn effective_front_domain_from_map(
    map: &HashMap<String, String>) -> String {
    front_domain_from(
        &std::env::var("VIREON_FRONT_DOMAIN").unwrap_or_default(),
        map.get("entry_domain").map(|s| s.as_str()).unwrap_or(""))
}

pub async fn effective_front_domain(pool: &SqlitePool) -> String {
    let entry = normalize_front_domain(&settings::get(pool, "entry_domain").await);
    if !entry.is_empty() { return entry; }
    front_domain()
}

/// Normalise extra_json for a domain/front inbound: mode, front
/// public port/host, proxy TLS, SS-WS bridge flag, and the xhttp
/// mode for the front kind. CDN front (:443): packet-up when unset
/// (ordinary POSTs + streaming GET; stream modes need a streaming
/// request body Cloudflare buffers). Direct front (!=443): never
/// force packet-up, and a packet-up left over from a previous CDN
/// front is reset to auto so link and xray sidecar agree; manual
/// stream-up/stream-one choices are kept.
pub fn normalize_domain_extra(extra: &mut Value, protocol: &str,
                              transport: &str, host: &str,
                              front: &str, front_port: i64) {
    if !extra.is_object() { *extra = json!({}); }
    extra["mode"] = json!("domain");
    extra["public_port"] = json!(front_port);
    if extra.get("public_host").and_then(|v| v.as_str())
        .unwrap_or("").is_empty() && !host.is_empty() {
        extra["public_host"] = json!(host);
    }
    extra["tls_mode"] = json!("proxy");
    if !front.is_empty() {
        // Client-facing endpoint is the front domain; internal
        // listen port/path stay as they are.
        extra["public_host"] = json!(front);
        extra["front"] = json!(if front_port == 443 { "cloudflare" } else { "direct" });
    }
    if transport == "xhttp" {
        let cur = extra.get("xhttp_mode").and_then(|v| v.as_str()).unwrap_or("");
        if cdn_front(front, front_port) && cur.is_empty() {
            extra["xhttp_mode"] = json!("packet-up");
        } else if front_port != 443 && cur == "packet-up" {
            extra["xhttp_mode"] = json!("auto");
        }
    }
    if protocol == "shadowsocks" && transport == "ws" {
        extra["bridge"] = json!(true);
        extra["bridge_kind"] = json!("v2ray-plugin");
    }
}

/// Normalise extra for an IP-mode inbound. tls_mode=proxy is kept:
/// it already means "core plain behind the front" everywhere
/// (sing-box tls strip, xray security=none+loopback, bridge
/// exclusion); the client link says security=none, honestly.
pub fn normalize_ip_extra(extra: &mut Value, protocol: &str,
                          transport: &str, ip: &str, entry_port: i64) {
    if !extra.is_object() { *extra = json!({}); }
    extra["mode"] = json!("ip");
    extra["front"] = json!("ip");
    extra["public_host"] = json!(ip);
    extra["public_port"] = json!(entry_port);
    extra["tls_mode"] = json!("proxy");
    if transport == "xhttp" {
        let cur = extra.get("xhttp_mode").and_then(|v| v.as_str()).unwrap_or("");
        if cur == "packet-up" { extra["xhttp_mode"] = json!("auto"); }
    }
    if protocol == "shadowsocks" && transport == "ws" {
        extra["bridge"] = json!(true);
        extra["bridge_kind"] = json!("v2ray-plugin");
    }
}

pub async fn backfill_domain_inbounds(pool: &SqlitePool) {
    // Effective front (env, else entry_domain setting): backfill
    // must rewrite host/sni/public_host to the same domain links
    // and nginx routes use, or the three disagree after a panel
    // entry_domain change with no env front configured.
    let front = effective_front_domain(pool).await;
    for ib in list_inbounds(pool).await {
        if !is_domain_inbound(&ib) { continue; }
        let mut extra = ib.extra.clone();
        if !extra.is_object() { extra = json!({}); }
        let before = extra.clone();
        normalize_domain_extra(&mut extra, &ib.protocol, &ib.transport,
                               &ib.host, &front, front_port());
        if !front.is_empty() && (ib.host != front || ib.sni != front) {
            // SNI/Host must be the front domain, not the panel one.
            let _ = sqlx::query(
                "UPDATE inbounds SET host=?, sni=? WHERE id=?")
                .bind(&front).bind(&front).bind(ib.id)
                .execute(pool).await;
        }
        if extra != before {
            let _ = sqlx::query(
                "UPDATE inbounds SET extra_json=?, updated_at=? WHERE id=?")
                .bind(extra.to_string()).bind(crate::now()).bind(ib.id)
                .execute(pool).await;
        }
    }
}

/// Apply an entry_domain setting change to existing domain
/// inbounds + nginx routes. Setting it backfills host/sni/
/// public_host to the new effective front; clearing it (with no
/// env front) reverts domain inbounds to the panel-domain
/// fallback chain instead of leaving the cleared domain baked
/// into every row. Env front set: entry_domain is inert by
/// design (env wins) and backfill keeps the env domain.
pub async fn apply_entry_domain_change(pool: &SqlitePool) {
    backfill_domain_inbounds(pool).await;
    if effective_front_domain(pool).await.is_empty() {
        let domain = panel_domain(pool).await;
        if !domain.is_empty() && domain != "example.com" {
            for ib in list_inbounds(pool).await {
                if !is_domain_inbound(&ib) { continue; }
                let mut extra = ib.extra.clone();
                if !extra.is_object() { extra = json!({}); }
                extra["public_host"] = json!(domain);
                if let Some(o) = extra.as_object_mut() {
                    o.remove("front");
                }
                let _ = sqlx::query(
                    "UPDATE inbounds SET host=?, sni=?, extra_json=?, \
                     updated_at=? WHERE id=?")
                    .bind(&domain).bind(&domain)
                    .bind(extra.to_string()).bind(crate::now()).bind(ib.id)
                    .execute(pool).await;
            }
        }
    }
    let _ = apply_nginx_routes(pool).await;
}

/// Legacy protocol-settings sync target: the first (MIN(id))
/// non-front inbound of the protocol, UNLESS it is a disabled
/// duplicate while another inbound of the same protocol is
/// enabled. The installer disables the seeded `<proto>-in` rows
/// once domain inbounds exist; a later PUT /api/protocols/{p}
/// {enabled:true} (installer re-run, admin toggle) used to
/// rewrite that MIN(id) row and resurrect the dead direct
/// duplicate (colliding port, unreachable host) alongside the
/// working domain inbounds. A disabled legacy row with no
/// enabled sibling is the only inbound, so the protocol toggle
/// still re-enables it (single-inbound deployments).
pub fn legacy_sync_target<'a>(existing: &'a [Inbound],
                              protocol: &str) -> Option<&'a Inbound> {
    // An enabled direct row is the live legacy inbound: sync it.
    if let Some(enabled) = existing.iter().find(|i|
        i.protocol == protocol && !is_front_inbound(i) && i.enabled) {
        return Some(enabled);
    }
    let candidate = existing.iter()
        .find(|i| i.protocol == protocol && !is_front_inbound(i))?;
    if existing.iter().any(|i|
        i.protocol == protocol && i.enabled && i.id != candidate.id) {
        return None;
    }
    Some(candidate)
}

/// Sync legacy protocol settings onto legacy_sync_target.
/// None fields keep the stored value; empty transport/security
/// keep it too (legacy COALESCE/NULLIF semantics). Returns
/// false when there is no target (incl. the resurrection guard).
#[allow(clippy::too_many_arguments)]
pub async fn sync_legacy_inbound(
    pool: &SqlitePool, protocol: &str, enabled: Option<bool>,
    port: Option<i64>, transport: Option<&str>,
    security: Option<&str>, path: Option<&str>,
    host: Option<&str>, sni: Option<&str>) -> bool {
    let existing = list_inbounds(pool).await;
    let Some(target) = legacy_sync_target(&existing, protocol) else {
        return false;
    };
    let id = target.id;
    sqlx::query(
        "UPDATE inbounds SET enabled=COALESCE(?,enabled),\
         port=COALESCE(?,port),\
         transport=COALESCE(NULLIF(?,''),transport),\
         security=COALESCE(NULLIF(?,''),security),\
         path=COALESCE(?,path),host=COALESCE(?,host),\
         sni=COALESCE(?,sni),updated_at=? WHERE id=?")
        .bind(enabled.map(|v| if v { 1 } else { 0 }))
        .bind(port).bind(transport).bind(security)
        .bind(path).bind(host).bind(sni)
        .bind(crate::now()).bind(id)
        .execute(pool).await.is_ok()
}

pub fn ss_ws_fallback(existing: &[Inbound], domain: &str) -> Option<Inbound> {
    if domain.is_empty() || domain.parse::<std::net::IpAddr>().is_ok() { return None; }
    let has_direct = existing.iter().any(|i| i.enabled
        && i.protocol == "shadowsocks" && i.transport == "tcp");
    let has_ws = existing.iter().any(|i|
        i.protocol == "shadowsocks" && i.transport == "ws");
    if !has_direct || has_ws { return None; }
    // Neutral random path like every new domain inbound (no
    // product/protocol string in the request line). Existing
    // deployments keep their stored path; host tooling reads the
    // path from the bridges output / VIREON_SS_WS_PATH.
    let path = unique_domain_path(existing, "ws",
        &uuid::Uuid::new_v4().simple().to_string()[..6]);
    Some(Inbound { id: 0, tag: "shadowsocks-ws".into(), name: "WS".into(),
        protocol: "shadowsocks".into(), transport: "ws".into(),
        security: "tls".into(), port: 11005, path,
        host: domain.into(), sni: domain.into(), enabled: true,
        extra: json!({"mode": "domain", "public_port": front_port(),
            "public_host": domain,
            "tls_mode": "proxy", "bridge": true,
            "bridge_kind": "v2ray-plugin"}) })
}

/// Panel domain for auto domain inbounds, in order: effective
/// front domain (VIREON_FRONT_DOMAIN env, else the entry_domain
/// setting), VIREON_PANEL_DOMAIN env, the global host setting,
/// else host of an existing WS inbound. Wiring entry_domain in
/// here (not just links) keeps domain-inbound creation, stored
/// host/sni/public_host, nginx route metadata and subscription
/// links on one and the same domain. Empty when only an IP /
/// placeholder is known (honest error upstream).
pub async fn panel_domain(pool: &SqlitePool) -> String {
    let map = settings::get_all(pool).await;
    let front = effective_front_domain_from_map(&map);
    if !front.is_empty() { return front; }
    let env = normalize_front_domain(
        &std::env::var("VIREON_PANEL_DOMAIN").unwrap_or_default());
    if !env.is_empty() { return env; }
    let host = map.get("host").cloned().unwrap_or_default();
    if !host.is_empty() && host != "example.com"
        && host.parse::<std::net::IpAddr>().is_err() { return host; }
    let existing = list_inbounds(pool).await;
    if let Some(d) = existing.iter()
        .find(|i| i.transport == "ws" && !i.host.is_empty()
            && i.host.parse::<std::net::IpAddr>().is_err())
        .map(|i| i.host.clone()) { return d; }
    // "example.com" placeholder is returned for legacy seeding
    // (SS-WS fallback); domain-mode creation rejects it honestly.
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        String::new()
    } else { host }
}

async fn ensure_ss_ws_fallback(pool: &SqlitePool) {
    let existing = list_inbounds(pool).await;
    let domain = panel_domain(pool).await;
    if let Some(ib) = ss_ws_fallback(&existing, &domain) {
        let now = crate::now();
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO inbounds(tag,name,protocol,transport,security,port,path,host,sni,enabled,extra_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?)")
            .bind(&ib.tag).bind(&ib.name).bind(&ib.protocol)
            .bind(&ib.transport).bind(&ib.security).bind(ib.port)
            .bind(&ib.path).bind(&ib.host).bind(&ib.sni)
            .bind(ib.extra.to_string()).bind(now).bind(now)
            .execute(pool).await;
    }
}

pub async fn seed_defaults(pool: &SqlitePool) {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM inbounds")
        .fetch_one(pool).await.unwrap_or(0);
    if count > 0 {
        backfill_domain_inbounds(pool).await;
        ensure_ss_ws_fallback(pool).await;
        return;
    }
    let map = settings::get_all(pool).await;
    let now = crate::now();
    for proto in INBOUND_PROTOCOLS {
        let ps = settings::protocol_settings(&map, proto);
        // Respect stored DB settings (e.g. SS ws on port 25235 with
        // host/path); only fall back when the stored combo is invalid.
        let (transport, security) = if proto == "shadowsocks"
            && !(matches!(ps.transport.as_str(), "tcp" | "ws")
                && matches!(ps.security.as_str(), "none" | "tls")
                && !(ps.transport == "tcp" && ps.security == "tls")) {
            ("tcp".to_string(), "none".to_string())
        } else { (ps.transport.clone(), ps.security.clone()) };
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO inbounds(tag,name,protocol,transport,security,port,path,host,sni,enabled,extra_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,'{}',?,?)")
            .bind(format!("{proto}-in")).bind(proto).bind(proto)
            .bind(transport).bind(security).bind(ps.port).bind(&ps.path)
            .bind(&ps.host).bind(&ps.sni).bind(now).bind(now)
            .execute(pool).await;
    }
    ensure_ss_ws_fallback(pool).await;
}

fn validate(b: &InboundBody, cur: Option<&Inbound>, front: &str) -> ApiResult<(String,String,String,String,i64,String,String,String,bool,Value)> {
    let pick = |v: &Option<String>, old: &str| v.clone().unwrap_or_else(|| old.to_string());
    let protocol = pick(&b.protocol, cur.map(|c| c.protocol.as_str()).unwrap_or("vless"));
    let transport = pick(&b.transport, cur.map(|c| c.transport.as_str()).unwrap_or("tcp"));
    let security = pick(&b.security, cur.map(|c| c.security.as_str()).unwrap_or("tls"));
    if !INBOUND_PROTOCOLS.contains(&protocol.as_str()) {
        return Err(ApiError::bad("protocol must be vless/vmess/trojan/shadowsocks"));
    }
    if !TRANSPORTS.contains(&transport.as_str()) {
        return Err(ApiError::bad("transport must be tcp/ws/grpc/httpupgrade/xhttp"));
    }
    if !SECURITIES.contains(&security.as_str()) {
        return Err(ApiError::bad("security must be none/tls/reality"));
    }
    if protocol == "shadowsocks"
        && (!matches!(transport.as_str(), "tcp" | "ws")
            || !matches!(security.as_str(), "none" | "tls")
            || (transport == "tcp" && security == "tls")) {
        return Err(ApiError::bad("shadowsocks inbound is tcp+none or ws (v2ray-plugin) with none/tls"));
    }
    if security == "reality" && protocol == "vmess" {
        return Err(ApiError::bad("reality is not supported for vmess"));
    }
    let port = b.port.or(cur.map(|c| c.port)).unwrap_or(443);
    if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
    let path = pick(&b.path, cur.map(|c| c.path.as_str()).unwrap_or(""));
    if path.len() > 256 || path.contains(char::is_whitespace) {
        return Err(ApiError::bad("invalid path"));
    }
    let mut host = pick(&b.host, cur.map(|c| c.host.as_str()).unwrap_or(""));
    let mut sni = pick(&b.sni, cur.map(|c| c.sni.as_str()).unwrap_or(""));
    for v in [&host, &sni] {
        if !v.is_empty() && !settings::valid_host(v) { return Err(ApiError::bad("invalid host/sni")); }
    }
    let enabled = b.enabled.or(cur.map(|c| c.enabled)).unwrap_or(true);
    let mut extra = cur.map(|c| c.extra.clone()).unwrap_or(json!({}));
    if let Some(e) = &b.extra {
        if let (Some(dst), Some(src)) = (extra.as_object_mut(), e.as_object()) {
            for (k, v) in src {
                if k == "reality_private_key" && v.as_str() == Some("***") { continue; }
                if v.is_null() { dst.remove(k); continue; }
                dst.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(pp) = extra.get("public_port") {
        if !pp.as_i64().is_some_and(|p| (1..=65535).contains(&p)) {
            return Err(ApiError::bad("extra.public_port must be 1..65535"));
        }
    }
    if let Some(tm) = extra.get("tls_mode").and_then(|v| v.as_str()) {
        if !matches!(tm, "core" | "proxy") {
            return Err(ApiError::bad("extra.tls_mode must be core or proxy"));
        }
    }
    // Domain topology normalization (create AND edit, any client):
    // an inbound behind the front domain (mode=domain, SS-WS
    // bridge, tls_mode=proxy, public_port=443/front port, or a
    // domain transport on an internal 11001..=11999 port with a
    // domain host + path) always carries mode=domain +
    // public_port=VIREON_FRONT_PORT. Previously inbounds
    // created/edited without those keys (empty public_port from the
    // form, manual API creates) leaked their internal listen port
    // into subscription links and vanished from nginx routes.
    {
        let probe = Inbound { id: cur.map(|c| c.id).unwrap_or(0),
            tag: String::new(), name: String::new(),
            protocol: protocol.clone(), transport: transport.clone(),
            security: security.clone(), port, path: path.clone(),
            host: host.clone(), sni: sni.clone(), enabled,
            extra: extra.clone() };
        if is_ip_inbound(&probe) {
            let ip = extra.get("public_host").and_then(|v| v.as_str())
                .filter(|v| !v.is_empty()).unwrap_or(&host).to_string();
            let entry = extra.get("public_port").and_then(|v| v.as_i64())
                .filter(|p| (1..=65535).contains(p)).unwrap_or(443);
            normalize_ip_extra(&mut extra, &protocol, &transport, &ip, entry);
        } else if is_domain_inbound(&probe) {
            // Effective front (env or entry_domain), resolved by
            // the caller which has the pool.
            normalize_domain_extra(&mut extra, &protocol, &transport,
                                   &host, front, front_port());
            if !front.is_empty() {
                // SNI/Host in links must be the front domain.
                host = front.to_string();
                sni = front.to_string();
            }
        }
    }
    if let Some(m)=extra.get("xhttp_mode").and_then(|v|v.as_str()) {
        if !matches!(m,"auto"|"packet-up"|"stream-up"|"stream-one") { return Err(ApiError::bad("xhttp_mode must be auto/packet-up/stream-up/stream-one")); }
    }
    if security == "reality" {
        if sni.is_empty() { sni="www.microsoft.com".into(); }
        let pk = extra.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let privk = extra.get("reality_private_key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if pk.is_empty() || privk.is_empty() || privk=="***" {
            let secret=x25519_dalek::StaticSecret::from(crate::random_bytes(32).try_into().unwrap_or([0u8;32]));
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            extra["reality_private_key"]=json!(URL_SAFE_NO_PAD.encode(secret.to_bytes()));
            extra["reality_public_key"]=json!(URL_SAFE_NO_PAD.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()));
        }
        if extra.get("reality_short_id").and_then(|v|v.as_str()).unwrap_or("").is_empty() {
            extra["reality_short_id"]=json!(hex::encode(&crate::random_bytes(4)));
        }
        if extra.get("reality_dest").and_then(|v|v.as_str()).unwrap_or("").is_empty() {
            extra["reality_dest"]=json!(format!("{sni}:443"));
        }
    }
    Ok((protocol, transport, security, path, port, host, sni,
        pick(&b.name, cur.map(|c| c.name.as_str()).unwrap_or("")), enabled, extra))
}

#[derive(Deserialize, Default)]
pub struct InboundBody {
    /// "domain" = auto front-domain inbound (internal port, unique
    /// path, nginx route generated); "direct" = allocated/custom port
    /// on the server IP. Absent = legacy behaviour (existing clients).
    pub mode: Option<String>,
    pub tag: Option<String>, pub name: Option<String>, pub protocol: Option<String>,
    pub transport: Option<String>, pub security: Option<String>, pub port: Option<i64>,
    pub path: Option<String>, pub host: Option<String>, pub sni: Option<String>,
    pub enabled: Option<bool>, pub extra: Option<Value>,
}


/// Per-user inbound selection: None = all enabled inbounds (default /
/// legacy), Some(ids) = exactly those inbounds for this user.
pub async fn user_inbound_ids(pool: &SqlitePool, user_id: i64) -> Option<Vec<i64>> {
    let rows: Vec<i64> = sqlx::query_scalar(
        "SELECT inbound_id FROM user_inbounds WHERE user_id=? ORDER BY inbound_id")
        .bind(user_id).fetch_all(pool).await.unwrap_or_default();
    if rows.is_empty() { None } else { Some(rows) }
}

pub async fn validate_inbound_ids(pool: &SqlitePool, ids: &[i64]) -> ApiResult<Vec<i64>> {
    let existing: BTreeSet<i64> = list_inbounds(pool).await.iter().map(|i| i.id).collect();
    let mut out: Vec<i64> = vec![];
    for id in ids {
        if !existing.contains(id) {
            return Err(ApiError::bad(format!("inbound {id} does not exist")));
        }
        if !out.contains(id) { out.push(*id); }
    }
    Ok(out)
}

/// Replace a user's inbound selection. None or empty = all inbounds.
pub async fn set_user_inbounds(pool: &SqlitePool, user_id: i64,
                               ids: Option<&[i64]>) -> ApiResult<()> {
    sqlx::query("DELETE FROM user_inbounds WHERE user_id=?")
        .bind(user_id).execute(pool).await?;
    if let Some(ids) = ids {
        for id in validate_inbound_ids(pool, ids).await? {
            sqlx::query("INSERT OR IGNORE INTO user_inbounds(user_id,inbound_id) VALUES(?,?)")
                .bind(user_id).bind(id).execute(pool).await?;
        }
    }
    Ok(())
}

pub async fn list(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let items: Vec<Value> = list_inbounds(&pool).await.iter().map(|i| i.to_json()).collect();
    let map = settings::get_all(&pool).await;
    Ok(Json(json!({"items": items, "domain": panel_domain(&pool).await,
        "front_domain": effective_front_domain_from_map(&map),
        "front_port": front_port(),
        "entry_mode": map.get("entry_mode").cloned().unwrap_or_else(|| "legacy".into()),
        "entry_public_ip": map.get("entry_public_ip").cloned().unwrap_or_default(),
        "entry_domain": map.get("entry_domain").cloned().unwrap_or_default(),
        "entry_port": map.get("entry_port").and_then(|v| v.parse::<i64>().ok()).unwrap_or(443),
        "domain_transports": DOMAIN_TRANSPORTS,
        "protocols": INBOUND_PROTOCOLS, "transports": TRANSPORTS, "securities": SECURITIES})))
}


/// Two enabled inbounds cannot listen on the same TCP port (the core
/// would fail to bind the second). Disabled inbounds may share.
pub fn port_conflict(existing: &[Inbound], port: i64, enabled: bool,
                     exclude_id: Option<i64>) -> Option<String> {
    if !enabled { return None; }
    existing.iter()
        .find(|i| i.enabled && i.port == port && Some(i.id) != exclude_id)
        .map(|i| i.tag.clone())
}

async fn check_port_conflict(pool: &SqlitePool, port: i64, enabled: bool,
                             exclude_id: Option<i64>) -> ApiResult<()> {
    if let Some(tag) = port_conflict(&list_inbounds(pool).await, port, enabled, exclude_id) {
        return Err(ApiError::bad(format!(
            "port {port} is already used by enabled inbound {tag}")));
    }
    Ok(())
}

/// Parse /proc/net/{tcp,tcp6,udp,udp6} content -> listening/bound ports.
/// TCP state 0A = LISTEN; UDP rows are bound sockets.
pub fn parse_proc_net_ports(content: &str, tcp: bool) -> BTreeSet<i64> {
    let mut out = BTreeSet::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 { continue; }
        if tcp && cols[3] != "0A" { continue; }
        if let Some((_, hex)) = cols[1].rsplit_once(':') {
            if let Ok(port) = i64::from_str_radix(hex, 16) {
                if port > 0 { out.insert(port); }
            }
        }
    }
    out
}

pub fn listening_ports() -> BTreeSet<i64> {
    let mut out = BTreeSet::new();
    for (path, tcp) in [("/proc/net/tcp", true), ("/proc/net/tcp6", true),
                        ("/proc/net/udp", false), ("/proc/net/udp6", false)] {
        if let Ok(c) = std::fs::read_to_string(path) {
            out.extend(parse_proc_net_ports(&c, tcp));
        }
    }
    out
}

/// Ports the host forwards/allocates to this server (e.g. Altare
/// allocations), from VIREON_ALLOCATED_PORTS env and/or the
/// `allocated_ports` setting, comma/space separated. This is the
/// only honest source for "open from outside" on such hosts; the
/// panel cannot discover provider allocations by itself.
pub fn parse_allocated_ports(raw: &str) -> BTreeSet<i64> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(|t| t.trim().trim_end_matches("/tcp").trim_end_matches("/udp")
            .parse::<i64>().ok())
        .filter(|p| (1..=65535).contains(p)).collect()
}

/// Common proxy ports checked for real local bind availability.
pub const CANDIDATE_PORTS: [i64; 10] =
    [443, 8443, 8080, 2053, 2083, 2087, 2096, 8880, 1080, 3128];

pub fn port_free_to_bind(port: i64) -> bool {
    std::net::TcpListener::bind(("0.0.0.0", port as u16)).is_ok()
}

/// Classify ports honestly by source. Selectable = allocated and not
/// used by an enabled inbound, plus candidate ports verified free to
/// bind locally right now. Listening/used ports are reported as busy.
pub fn classify_ports(allocated: &BTreeSet<i64>, listening: &BTreeSet<i64>,
                      existing: &[Inbound],
                      free_check: impl Fn(i64) -> bool) -> Value {
    let used: BTreeSet<i64> = existing.iter().filter(|i| i.enabled)
        .map(|i| i.port).collect();
    let mut available = vec![];
    for p in allocated {
        if !used.contains(p) {
            available.push(json!({"port": p, "source": "allocated",
                "listening": listening.contains(p)}));
        }
    }
    for p in CANDIDATE_PORTS {
        if allocated.contains(&p) || used.contains(&p)
            || listening.contains(&p) { continue; }
        if free_check(p) {
            available.push(json!({"port": p, "source": "free",
                "listening": false}));
        }
    }
    available.sort_by_key(|v| v["port"].as_i64().unwrap_or(0));
    // Port Manager view: who owns what, what may share, conflicts.
    let mut owners: std::collections::BTreeMap<i64, Vec<String>> = Default::default();
    for i in existing.iter().filter(|i| i.enabled) {
        owners.entry(i.port).or_default().push(i.tag.clone());
    }
    let conflicts: Vec<Value> = owners.iter().filter(|(_, v)| v.len() > 1)
        .map(|(port, tags)| json!({"port": port, "tags": tags,
            "error": format!("port {port} used by multiple enabled inbounds")}))
        .collect();
    let entry_ports: BTreeSet<i64> = existing.iter()
        .filter(|i| i.enabled && is_front_inbound(i))
        .map(|i| public_port(i)).collect();
    json!({
        "available": available,
        "port_manager": {
            "protected": [{"port": 22, "owner": "ssh"}],
            "entry_ports": entry_ports.iter().collect::<Vec<_>>(),
            "shared_entry_inbounds": existing.iter()
                .filter(|i| i.enabled && is_front_inbound(i))
                .map(|i| json!({"tag": i.tag, "protocol": i.protocol,
                    "transport": i.transport, "path": i.path,
                    "entry_port": public_port(i), "internal_port": i.port,
                    "mode": if is_ip_inbound(i) { "ip" } else { "domain" }}))
                .collect::<Vec<_>>(),
            "own_port_inbounds": existing.iter()
                .filter(|i| i.enabled && !is_front_inbound(i))
                .map(|i| json!({"tag": i.tag, "protocol": i.protocol,
                    "transport": i.transport, "port": i.port}))
                .collect::<Vec<_>>(),
            "conflicts": conflicts,
            "sharing": {
                "entry_tcp_path_routed": ["vless/ws","vless/xhttp","vless/httpupgrade","vless/grpc","vmess/ws","vmess/xhttp","vmess/httpupgrade","vmess/grpc","trojan/ws","trojan/xhttp","trojan/httpupgrade","trojan/grpc","shadowsocks/ws"],
                "entry_tcp_sni_split": ["mtproto (FakeTLS SNI via stream ssl_preread)"],
                "same_number_udp": ["wireguard (UDP side of entry port)"],
                "own_port_required": ["shadowsocks/tcp","vless/tcp","vmess/tcp","trojan/tcp","reality","amneziawg/udp","sudoku/tcp"]
            }
        },
        "allocated": allocated.iter().collect::<Vec<_>>(),
        "listening": listening.iter().collect::<Vec<_>>(),
        "used_by_inbounds": existing.iter().filter(|i| i.enabled)
            .map(|i| json!({"port": i.port, "tag": i.tag}))
            .collect::<Vec<_>>(),
    })
}

/// GET /api/inbounds/ports — open/available ports for the add-inbound
/// form, each labelled with its real source, plus busy ports.
pub async fn ports(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let mut allocated = parse_allocated_ports(
        &std::env::var("VIREON_ALLOCATED_PORTS").unwrap_or_default());
    allocated.extend(parse_allocated_ports(
        map.get("allocated_ports").map(|s| s.as_str()).unwrap_or("")));
    let existing = list_inbounds(&pool).await;
    Ok(Json(classify_ports(&allocated, &listening_ports(), &existing,
                           port_free_to_bind)))
}

// ---------- Auto domain inbounds (Arshia-Panel style) ----------
// Creating an inbound in "domain" mode just works on the front
// domain:VIREON_FRONT_PORT (default 443):
// the panel auto-assigns a free internal port and a unique path,
// defaults host/SNI to the panel domain, forces tls terminated by the
// reverse proxy, and generates nginx location routes (applied by the
// panel when VIREON_NGINX_ROUTES_FILE is set, or by
// scripts/sync_nginx_routes.py from the host sync watcher). Many
// domain inbounds share the front port via distinct paths; no
// allocated port
// per inbound. Direct mode keeps allocated/custom IP ports.

pub const DOMAIN_TRANSPORTS: [&str; 4] = ["ws", "xhttp", "httpupgrade", "grpc"];

pub fn is_domain_mode(ib: &Inbound) -> bool {
    is_domain_inbound(ib)
}

/// First free internal port in 11001..=11999: not used by an enabled
/// inbound and not currently listening on the host.
pub fn auto_internal_port(existing: &[Inbound], listening: &BTreeSet<i64>) -> Option<i64> {
    let used: BTreeSet<i64> = existing.iter().filter(|i| i.enabled)
        .map(|i| i.port).collect();
    (11001..=11999).find(|p| !used.contains(p) && !listening.contains(p))
}

/// Unique neutral path not used by any inbound. Iran/DPI: the old
/// /vireon-<protocol>-<suffix> shape advertised the panel and the
/// protocol in every request line; new inbounds get a path that
/// looks like an ordinary API route. Existing inbounds keep their
/// paths (renaming would break live configs/nginx routes).
pub fn unique_domain_path(existing: &[Inbound], transport: &str, suffix: &str) -> String {
    let taken: BTreeSet<&str> = existing.iter().map(|i| i.path.as_str()).collect();
    // grpc: the path IS the serviceName (path minus leading '/').
    // A slash-bearing serviceName (api/v1/<random>) makes some
    // clients (ZedSecure/Xray, measured live 2026-12-22 on
    // vmess-grpc) POST the bare service path without the /Tun
    // method suffix, and the core 404s it. New grpc inbounds get a
    // single-segment neutral path so serviceName has no slash and
    // clients append /Tun normally. Existing grpc inbounds keep
    // their path; nginx_routes_conf emits a bare-path shim for them.
    let base = if transport == "grpc" {
        format!("/api-{suffix}")
    } else {
        format!("/api/v1/{suffix}")
    };
    if !taken.contains(base.as_str()) { return base; }
    for n in 2..1000 {
        let cand = format!("{base}-{n}");
        if !taken.contains(cand.as_str()) { return cand; }
    }
    format!("{base}-{}", crate::now())
}

pub fn valid_domain_path(path: &str) -> bool {
    path.starts_with('/') && path.len() > 1 && path.len() <= 128
        && !path.contains("..")
        && path.chars().all(|c| c.is_ascii_alphanumeric()
            || matches!(c, '/' | '-' | '_' | '.'))
}

/// nginx location blocks for ALL enabled domain inbounds (ws,
/// xhttp, httpupgrade, grpc, SS-WS bridge), however they were
/// created. Duplicate paths: first inbound wins (nginx would
/// reject duplicate locations and take every route down).
pub fn nginx_routes_conf(inbounds: &[Inbound]) -> String {
    let mut out = String::from(
        "# Generated by AZARAKHSH - do not edit. Include inside the front\n\
         # domain HTTP server block: include <this-file>;\n\
         # Only inbound paths are routed here - never add a panel/\n\
         # admin location to the front server block; everything else\n\
         # on the front hostname falls to the decoy/404 fallback\n\
         # (installer/nginx-front.conf.example). Do not duplicate\n\
         # these locations statically in the front server block:\n\
         # nginx rejects duplicate locations, and a stale static\n\
         # copy silently shadows the generated route.\n\
         # BEGIN VIREON GENERATED ROUTES\n");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for ib in inbounds.iter().filter(|i| i.enabled && is_front_inbound(i)) {
        let path = if ib.path.starts_with('/') { ib.path.clone() }
            else { format!("/{}", ib.path) };
        if !valid_domain_path(&path) || !seen.insert(path.clone()) { continue; }
        // xhttp and grpc clients append sub-paths (xhttp session
        // paths; grpc POSTs to /<serviceName>/Tun), so both need a
        // prefix location: an exact `location =` never matches the
        // real request and it falls through to the decoy/404
        // (measured live 2026-12-22: new vmess/trojan grpc inbounds
        // with exact locations got no ping while the older static
        // prefix vless-grpc location worked). ws/httpupgrade/SS-WS
        // request the path itself and match exactly.
        let loc = if matches!(ib.transport.as_str(), "xhttp" | "grpc") {
            format!("location {path} ")
        } else {
            format!("location = {path} ")
        };
        out.push_str(&format!("\n# {} {} {} -> 127.0.0.1:{}\n", ib.tag,
            ib.protocol, ib.transport, ib.port));
        if ib.transport == "grpc" {
            // Bare-path shim: with a slash-bearing serviceName
            // (legacy /api/v1/<random> paths) some clients POST the
            // bare service path without /Tun and the core 404s
            // (vmess-grpc, live 2026-12-22). The exact location
            // wins over the prefix one for that request and
            // grpc_pass with a URI rewrites it to <path>/Tun.
            // Normal /<serviceName>/Tun requests hit the prefix
            // location below unchanged.
            out.push_str(&format!(
                "location = {path} {{\n    grpc_pass grpc://127.0.0.1:{}{path}/Tun;\n    grpc_set_header Host $host;\n    grpc_read_timeout 86400s;\n}}\n",
                ib.port));
            out.push_str(&format!(
                "{loc}{{\n    grpc_pass grpc://127.0.0.1:{};\n    grpc_set_header Host $host;\n    grpc_read_timeout 86400s;\n}}\n",
                ib.port));
        } else {
            // httpupgrade only: Xray/ZedSecure clients send a
            // WebSocket-style handshake (Sec-WebSocket-Key etc.) and
            // sing-box's httpupgrade server 404s any request carrying
            // Sec-WebSocket-Key (verified live 2026-12-21: blanking
            // these four headers -> 101 + traffic). ws/xhttp/SS-WS
            // must keep their Sec-WebSocket-* headers.
            let ws_blank = if ib.transport == "httpupgrade" {
                "    proxy_set_header Sec-WebSocket-Key \"\";\n    proxy_set_header Sec-WebSocket-Version \"\";\n    proxy_set_header Sec-WebSocket-Protocol \"\";\n    proxy_set_header Sec-WebSocket-Extensions \"\";\n"
            } else { "" };
            out.push_str(&format!(
                "{loc}{{\n    proxy_pass http://127.0.0.1:{};\n    proxy_http_version 1.1;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection \"upgrade\";\n    proxy_set_header Host $host;\n{}    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $scheme;\n    proxy_buffering off;\n    proxy_request_buffering off;\n    proxy_read_timeout 86400s;\n    proxy_send_timeout 86400s;\n}}\n",
                ib.port, ws_blank));
        }
    }
    out.push_str("\n# END VIREON GENERATED ROUTES\n");
    out
}

/// Extract `location ... { ... }` blocks (with an immediately
/// preceding comment line) from an nginx conf fragment.
/// Returns (location_path, block_text, generated_comment, exact).
/// `exact` distinguishes `location = /x` from prefix `location /x`:
/// both may legitimately coexist for one path (grpc bare-path shim
/// next to its prefix route), so merge keys on (exact, path), not
/// path alone — otherwise a manual exact location is dropped just
/// because a generated prefix route shares its path.
pub fn nginx_location_blocks(conf: &str) -> Vec<(String, String, bool, bool)> {
    let mut out = vec![];
    let lines: Vec<&str> = conf.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_start();
        if !line.starts_with("location ") && !line.starts_with("location\t") {
            i += 1; continue;
        }
        let rest = line["location".len()..].trim_start();
        let exact = rest.starts_with('=');
        let rest = rest.strip_prefix('=').map(|r| r.trim_start()).unwrap_or(rest);
        let path = rest.split(|c: char| c.is_whitespace() || c == '{')
            .next().unwrap_or("").to_string();
        // Brace-match from the first '{' on/after this line.
        let mut depth = 0i32; let mut started = false; let mut j = i;
        while j < lines.len() {
            for c in lines[j].chars() {
                if c == '{' { depth += 1; started = true; }
                else if c == '}' { depth -= 1; }
            }
            j += 1;
            if started && depth <= 0 { break; }
        }
        let generated_comment = i > 0 && lines[i - 1].trim_start()
            .starts_with('#') && lines[i - 1].contains(" -> 127.0.0.1:");
        let start = if generated_comment { i - 1 } else { i };
        out.push((path, lines[start..j].join("\n") + "\n", generated_comment, exact));
        i = j;
    }
    out
}

/// Merge freshly generated routes with manual locations already in
/// the routes file. Regeneration previously overwrote the whole
/// file: when generation came back empty (domain inbounds not
/// recognised), hand-written locations were lost and every such
/// config died. Manual blocks (no generated comment, path not in
/// the new generated set) are preserved verbatim; stale generated
/// blocks are dropped so disabling an inbound removes its route.
pub fn merge_nginx_routes(existing: &str, generated: &str) -> String {
    let generated_keys: BTreeSet<(bool, String)> =
        nginx_location_blocks(generated)
            .into_iter().map(|(p, _, _, exact)| (exact, p)).collect();
    let manual: Vec<String> = nginx_location_blocks(existing).into_iter()
        .filter(|(path, _, gen, exact)|
            !gen && !generated_keys.contains(&(*exact, path.clone())))
        .map(|(_, block, _, _)| block).collect();
    if manual.is_empty() { return generated.to_string(); }
    format!("{generated}\n# Manual locations preserved by AZARAKHSH\n{}\n",
        manual.join("\n"))
}

fn run_shell(cmd: &str) -> Result<(), String> {
    if cmd.trim().is_empty() { return Ok(()); }
    // Hard 15s timeout via coreutils timeout(1): a hung nginx
    // test/reload must not block the request (or the panel) forever.
    let out = std::process::Command::new("timeout").arg("15")
        .arg("sh").arg("-c").arg(cmd)
        .output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let err = err.trim();
        Err(if err.is_empty() { format!("command failed: {cmd}") }
            else { err.chars().take(500).collect() })
    }
}

/// Write generated nginx routes + test + reload, with rollback to the
/// previous file content on any failure. Only when the operator set
/// VIREON_NGINX_ROUTES_FILE (panel can write it); otherwise the host
/// sync script applies routes and we say so honestly.
pub async fn apply_nginx_routes(pool: &SqlitePool) -> Value {
    let file = std::env::var("VIREON_NGINX_ROUTES_FILE").unwrap_or_default();
    if file.trim().is_empty() {
        return json!({"status": "not_configured",
            "hint": "set VIREON_NGINX_ROUTES_FILE on the panel or run scripts/sync_nginx_routes.py in the host sync watcher"});
    }
    let generated = nginx_routes_conf(&list_inbounds(pool).await);
    let old = std::fs::read_to_string(&file).ok();
    // Never clobber hand-written locations in the routes file.
    let conf = merge_nginx_routes(old.as_deref().unwrap_or(""), &generated);
    if old.as_deref() == Some(conf.as_str()) {
        return json!({"status": "unchanged", "file": file});
    }
    let tmp = format!("{file}.tmp");
    let write = std::fs::write(&tmp, &conf)
        .and_then(|_| std::fs::rename(&tmp, &file));
    if let Err(e) = write {
        return json!({"status": "error", "file": file,
            "error": format!("write routes file: {e}")});
    }
    let test_cmd = std::env::var("VIREON_NGINX_TEST_CMD").unwrap_or_default();
    let reload_cmd = std::env::var("VIREON_NGINX_RELOAD_CMD").unwrap_or_default();
    let result = run_shell(&test_cmd).and_then(|_| run_shell(&reload_cmd));
    match result {
        Ok(()) => json!({"status": "applied", "file": file}),
        Err(e) => {
            // Roll back file and best-effort reload of the old config.
            match &old {
                Some(c) => { let _ = std::fs::write(&file, c); }
                None => { let _ = std::fs::remove_file(&file); }
            }
            let _ = run_shell(&reload_cmd);
            json!({"status": "error", "file": file, "rolled_back": true,
                "error": e})
        }
    }
}

/// GET /api/inbounds/nginx — generated routes for host sync tooling.
pub async fn nginx_routes(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let all = list_inbounds(&pool).await;
    let front = effective_front_domain(&pool).await;
    let routes: Vec<Value> = all.iter()
        .filter(|i| i.enabled && is_front_inbound(i))
        .map(|i| json!({"tag": i.tag, "protocol": i.protocol,
            "transport": i.transport, "path": i.path, "port": i.port,
            "public_host": effective_public_host(i, "", &front), "public_port": public_port(i)}))
        .collect();
    Ok(Json(json!({"conf": nginx_routes_conf(&all), "routes": routes})))
}

/// Transform a create/update body in domain mode into concrete fields.
/// `cur` is the existing inbound on update (keeps its port/path).
async fn prepare_domain_body(pool: &SqlitePool, body: &mut InboundBody,
                             cur: Option<&Inbound>) -> ApiResult<()> {
    let domain = panel_domain(pool).await;
    if domain.is_empty() || domain == "example.com" {
        return Err(ApiError::bad(
            "panel domain is not configured (set host setting or VIREON_PANEL_DOMAIN)"));
    }
    let protocol = body.protocol.clone()
        .or_else(|| cur.map(|c| c.protocol.clone()))
        .unwrap_or_else(|| "vless".into());
    let transport = body.transport.clone()
        .or_else(|| cur.map(|c| c.transport.clone()))
        .unwrap_or_else(|| "ws".into());
    if protocol == "shadowsocks" && transport != "ws" {
        return Err(ApiError::bad(
            "shadowsocks on domain uses ws (v2ray-plugin); direct SS needs an allocated port"));
    }
    if !DOMAIN_TRANSPORTS.contains(&transport.as_str()) {
        return Err(ApiError::bad(
            "domain mode transport must be ws/xhttp/httpupgrade/grpc (tcp/reality need a direct allocated port)"));
    }
    if body.security.as_deref() == Some("reality") {
        return Err(ApiError::bad("reality needs direct mode with an allocated port"));
    }
    let existing = list_inbounds(pool).await;
    if protocol == "shadowsocks"
        && !existing.iter().any(|i| i.enabled && i.protocol == "shadowsocks"
            && i.transport == "tcp" && Some(i.id) != cur.map(|c| c.id)) {
        return Err(ApiError::bad(
            "shadowsocks domain bridge needs an enabled direct shadowsocks inbound first"));
    }
    body.protocol = Some(protocol.clone());
    body.transport = Some(transport.clone());
    body.security = Some("tls".into());
    if body.port.is_none() && cur.is_none() {
        body.port = Some(auto_internal_port(&existing, &listening_ports())
            .ok_or_else(|| ApiError::internal("no free internal port"))?);
    }
    let path = body.path.clone().filter(|p| !p.is_empty())
        .or_else(|| cur.map(|c| c.path.clone()).filter(|p| !p.is_empty()));
    let path = match path {
        Some(p) => {
            let p = if p.starts_with('/') { p } else { format!("/{p}") };
            if !valid_domain_path(&p) {
                return Err(ApiError::bad("invalid domain path"));
            }
            if existing.iter().any(|i| i.path == p
                && Some(i.id) != cur.map(|c| c.id)) {
                return Err(ApiError::bad(format!("path {p} is already used")));
            }
            p
        }
        None => unique_domain_path(&existing, &transport,
            &uuid::Uuid::new_v4().simple().to_string()[..6]),
    };
    body.path = Some(path);
    let front = effective_front_domain(pool).await;
    if !front.is_empty() {
        // domain == effective front here (panel_domain prefers
        // it): host/SNI/public_host all carry that one domain,
        // whether it came from env or the entry_domain setting.
        body.host = Some(domain.clone());
        body.sni = Some(domain.clone());
    } else {
        if body.host.as_deref().unwrap_or("").is_empty() && cur.is_none() {
            body.host = Some(domain.clone());
        }
        if body.sni.as_deref().unwrap_or("").is_empty() && cur.is_none() {
            body.sni = Some(domain.clone());
        }
    }
    let mut extra = body.extra.clone().unwrap_or(json!({}));
    if !extra.is_object() { extra = json!({}); }
    // panel_domain() already prefers the effective front domain
    // (env, else entry_domain), so `domain` is the front domain
    // when one is configured; SNI/Host and public_host must all
    // be that domain.
    normalize_domain_extra(&mut extra, &protocol, &transport,
                           &domain, &front, front_port());
    extra["public_host"] = json!(domain);
    body.extra = Some(extra);
    Ok(())
}


/// IP Mode create/update: one public IPv4 + one entry port, no
/// domain/DNS/Cloudflare. Entry host/port come from body host /
/// extra.public_port, else entry_* settings, else global host if it
/// is an IP. security=none (plain HTTP entry; see docs/ENTRY.md for
/// the honest encryption warning), sni cleared.
async fn prepare_ip_body(pool: &SqlitePool, body: &mut InboundBody,
                         cur: Option<&Inbound>) -> ApiResult<()> {
    // Env front only: an entry_domain setting is the panel/front
    // fallback domain and IP rows are self-describing, so the two
    // can coexist (installer sets entry_domain on every install);
    // a deployment-pinned env front is a hard topology choice.
    if !front_domain().is_empty() {
        return Err(ApiError::bad(
            "IP mode and VIREON_FRONT_DOMAIN are mutually exclusive fronts"));
    }
    let map = settings::get_all(pool).await;
    let ip = body.host.clone().filter(|h| !h.trim().is_empty())
        .or_else(|| body.extra.as_ref()
            .and_then(|e| e.get("public_host")).and_then(|v| v.as_str())
            .map(|s| s.to_string()))
        .or_else(|| map.get("entry_public_ip").cloned().filter(|v| !v.is_empty()))
        .or_else(|| map.get("host").cloned())
        .unwrap_or_default();
    let ip = ip.trim().to_string();
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(ApiError::bad(
            "IP mode needs a public IPv4 (set entry_public_ip in settings or host)"));
    }
    let entry_port = body.extra.as_ref()
        .and_then(|e| e.get("public_port")).and_then(|v| v.as_i64())
        .or_else(|| map.get("entry_port").and_then(|v| v.parse::<i64>().ok()))
        .filter(|p| (1..=65535).contains(p)).unwrap_or(443);
    // Port Manager protection: entry must not steal SSH/panel.
    let panel_port = map.get("panel_port").and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(8080);
    if entry_port == 22 || entry_port == panel_port {
        return Err(ApiError::bad(format!(
            "entry port {entry_port} collides with SSH/panel port; choose another")));
    }
    let protocol = body.protocol.clone()
        .or_else(|| cur.map(|c| c.protocol.clone()))
        .unwrap_or_else(|| "vless".into());
    let transport = body.transport.clone()
        .or_else(|| cur.map(|c| c.transport.clone()))
        .unwrap_or_else(|| "ws".into());
    if protocol == "shadowsocks" && transport != "ws" {
        return Err(ApiError::bad(
            "shadowsocks in IP mode uses ws (v2ray-plugin) on the entry port; direct SS needs its own port"));
    }
    if !DOMAIN_TRANSPORTS.contains(&transport.as_str()) {
        return Err(ApiError::bad(
            "IP mode transport must be ws/xhttp/httpupgrade/grpc (tcp/reality need a direct port)"));
    }
    if body.security.as_deref() == Some("reality") {
        return Err(ApiError::bad("reality needs direct mode with its own port"));
    }
    let existing = list_inbounds(pool).await;
    if protocol == "shadowsocks"
        && !existing.iter().any(|i| i.enabled && i.protocol == "shadowsocks"
            && i.transport == "tcp" && Some(i.id) != cur.map(|c| c.id)) {
        return Err(ApiError::bad(
            "shadowsocks IP bridge needs an enabled direct shadowsocks inbound first (loopback upstream)"));
    }
    body.protocol = Some(protocol.clone());
    body.transport = Some(transport.clone());
    body.security = Some("none".into());
    body.host = Some(ip.clone());
    body.sni = Some(String::new());
    if body.port.is_none() && cur.is_none() {
        body.port = Some(auto_internal_port(&existing, &listening_ports())
            .ok_or_else(|| ApiError::internal("no free internal port"))?);
    }
    let path = body.path.clone().filter(|p| !p.is_empty())
        .or_else(|| cur.map(|c| c.path.clone()).filter(|p| !p.is_empty()));
    let path = match path {
        Some(p) => {
            let p = if p.starts_with('/') { p } else { format!("/{p}") };
            if !valid_domain_path(&p) {
                return Err(ApiError::bad("invalid path"));
            }
            if existing.iter().any(|i| i.path == p
                && Some(i.id) != cur.map(|c| c.id)) {
                return Err(ApiError::bad(format!("path {p} is already used")));
            }
            p
        }
        None => unique_domain_path(&existing, &transport,
            &uuid::Uuid::new_v4().simple().to_string()[..6]),
    };
    body.path = Some(path);
    let mut extra = body.extra.clone().unwrap_or(json!({}));
    if !extra.is_object() { extra = json!({}); }
    normalize_ip_extra(&mut extra, &protocol, &transport, &ip, entry_port);
    body.extra = Some(extra);
    Ok(())
}

pub async fn create(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>, Json(mut body): Json<InboundBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    match body.mode.as_deref() {
        Some("domain") => prepare_domain_body(&pool, &mut body, None).await?,
        Some("ip") => prepare_ip_body(&pool, &mut body, None).await?,
        Some("direct") | None => {}
        Some(_) => return Err(ApiError::bad("mode must be domain, ip or direct")),
    }
    let front = effective_front_domain(&pool).await;
    let (protocol, transport, security, path, port, host, sni, name, enabled, extra) =
        validate(&body, None, &front)?;
    let mut tag = body.tag.clone().filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| format!("{protocol}-{transport}-{port}"));
    if tag.len() > 64 || tag.contains(char::is_whitespace) {
        return Err(ApiError::bad("invalid tag"));
    }
    if matches!(body.mode.as_deref(), Some("domain") | Some("ip"))
        && list_inbounds(&pool).await.iter().any(|i| i.tag == tag) {
        tag = format!("{tag}-{}", &uuid::Uuid::new_v4().simple().to_string()[..6]);
    }
    check_port_conflict(&pool, port, enabled, None).await?;
    let now = crate::now();
    let extra = encrypt_extra_secrets(&extra)?;
    let id = sqlx::query(
        "INSERT INTO inbounds(tag,name,protocol,transport,security,port,path,host,sni,enabled,extra_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(&tag).bind(&name).bind(&protocol).bind(&transport).bind(&security)
        .bind(port).bind(&path).bind(&host).bind(&sni)
        .bind(if enabled { 1 } else { 0 }).bind(extra.to_string())
        .bind(now).bind(now).execute(&pool).await?.last_insert_rowid();
    audit::log(&pool, Some(ctx.admin_id), "inbound.create", &tag, "").await;
    let ib = list_inbounds(&pool).await.into_iter().find(|i| i.id == id)
        .ok_or_else(|| ApiError::internal("inbound vanished"))?;
    let mut out = ib.to_json();
    backfill_domain_inbounds(&pool).await;
    out["nginx"] = apply_nginx_routes(&pool).await;
    Ok(Json(out))
}

async fn fetch(pool: &SqlitePool, id: i64) -> ApiResult<Inbound> {
    list_inbounds(pool).await.into_iter().find(|i| i.id == id)
        .ok_or_else(|| ApiError::not_found("inbound not found"))
}

pub async fn update(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
    Json(mut body): Json<InboundBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let cur = fetch(&pool, id).await?;
    match body.mode.as_deref() {
        Some("domain") => prepare_domain_body(&pool, &mut body, Some(&cur)).await?,
        Some("ip") => prepare_ip_body(&pool, &mut body, Some(&cur)).await?,
        Some("direct") => {
            // Switching to direct: drop domain routing keys.
            let mut extra = body.extra.clone().unwrap_or(json!({}));
            if let Some(o) = extra.as_object_mut() {
                o.insert("mode".into(), Value::Null);
                o.insert("public_port".into(), Value::Null);
                o.insert("public_host".into(), Value::Null);
                o.insert("tls_mode".into(), Value::Null);
            }
            body.extra = Some(extra);
        }
        None => {}
        Some(_) => return Err(ApiError::bad("mode must be domain, ip or direct")),
    }
    let front = effective_front_domain(&pool).await;
    let (protocol, transport, security, path, port, host, sni, name, enabled, extra) =
        validate(&body, Some(&cur), &front)?;
    check_port_conflict(&pool, port, enabled, Some(id)).await?;
    let tag = body.tag.clone().filter(|t| !t.trim().is_empty()).unwrap_or(cur.tag.clone());
    let extra = encrypt_extra_secrets(&extra)?;
    sqlx::query("UPDATE inbounds SET tag=?,name=?,protocol=?,transport=?,security=?,port=?,path=?,host=?,sni=?,enabled=?,extra_json=?,updated_at=? WHERE id=?")
        .bind(&tag).bind(&name).bind(&protocol).bind(&transport).bind(&security)
        .bind(port).bind(&path).bind(&host).bind(&sni)
        .bind(if enabled { 1 } else { 0 }).bind(extra.to_string())
        .bind(crate::now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "inbound.update", &tag, "").await;
    let mut out = fetch(&pool, id).await?.to_json();
    backfill_domain_inbounds(&pool).await;
    out["nginx"] = apply_nginx_routes(&pool).await;
    Ok(Json(out))
}

pub async fn delete(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let cur = fetch(&pool, id).await?;
    sqlx::query("DELETE FROM inbounds WHERE id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "inbound.delete", &cur.tag, "").await;
    backfill_domain_inbounds(&pool).await;
    Ok(Json(json!({"ok": true, "nginx": apply_nginx_routes(&pool).await})))
}

/// Client link for one user on one inbound. Env-front only;
/// production callers with a pool/map must use inbound_link_with
/// + effective_front_domain so entry_domain applies.
pub fn inbound_link(ib: &Inbound, credential: &str, extra: &Value,
    global_host: &str, geo: &geo::GeoInfo) -> Result<String, String>
{
    inbound_link_with(ib, credential, extra, global_host, geo,
                      &front_domain(), front_port())
}

/// Pure form (front domain/port explicit) so link-vs-inbound-vs-
/// core consistency is testable without env races.
pub fn inbound_link_with(ib: &Inbound, credential: &str, extra: &Value,
    global_host: &str, geo: &geo::GeoInfo, front: &str,
    front_port: i64) -> Result<String, String>
{
    // Client-facing endpoint may differ from the core listen socket:
    // behind a reverse proxy (front domain:VIREON_FRONT_PORT ->
    // nginx -> local WS inbound :11001) the link must carry the
    // public port, not the listen port, or every config except
    // direct-UDP WireGuard gets no ping.
    let domain_ib = is_domain_inbound_with(ib, front_port);
    let host = effective_public_host(ib, global_host, front);
    let sni_owned;
    let sni = if domain_ib && !front.trim().is_empty() {
        sni_owned = front.trim().to_string(); &sni_owned
    } else { &ib.sni };
    let public_port = public_port_with(ib, front_port);
    let base = geo::config_name(geo, &ib.protocol);
    let name = if ib.name.is_empty() || ib.name == ib.protocol { base }
        else { format!("{base} {}", ib.name) };
    // xhttp mode must equal the xray server mode: packet-up
    // behind nginx (front/IP entry), the inbound's own mode when
    // direct. Env-derived auto mismatched the sidecar for
    // IP-mode (security=none) and direct-front clients.
    let xhttp_mode = if ib.transport == "xhttp" {
        if is_front_inbound(ib) { "packet-up" }
        else { xhttp_mode_with(ib, front, front_port) }
    } else { "" };
    let ctx = protocols::LinkCtx { host: &host, port: public_port,
        name: &name, wg_server_public: "", transport: &ib.transport,
        security: &ib.security, path: &ib.path, sni, insecure: false,
        pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1",
        up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false,
        reality_public_key: ib.extra_str("reality_public_key"),
        reality_short_id: ib.extra_str("reality_short_id"),
        xhttp_mode };
    protocols::client_link(&ib.protocol, credential, extra, &ctx)
}

/// CDN variant: dial Arvan edge IP:443, SNI/Host = CDN domain.
/// Only WS+TLS can traverse an HTTP CDN; MTProto/UDP cannot.
pub fn inbound_link_cdn(ib: &Inbound, credential: &str, extra: &Value,
    geo: &geo::GeoInfo, edge_ip: &str, cdn_domain: &str) -> Result<String,String> {
    if !matches!(ib.transport.as_str(), "ws"|"xhttp") { return Err("cdn route supports ws/xhttp transport only".into()); }
    let name = format!("CDNarvan {} {} {}", geo::config_name(geo,&ib.protocol), ib.transport.to_uppercase(), edge_ip.rsplit('.').next().unwrap_or(""));
    let ctx = protocols::LinkCtx { host: edge_ip, port: 443, name: &name,
        wg_server_public: "", transport: &ib.transport, security: "tls", path: &ib.path,
        sni: cdn_domain, insecure: false, pinned_ca256: "", mtu: 1280,
        keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
        obfs_password: "", wg_ws: false, reality_public_key: "",
        reality_short_id: "", xhttp_mode: if ib.transport=="xhttp" {"packet-up"} else {""} };
    protocols::client_link(&ib.protocol, credential, extra, &ctx)
}
async fn users_for(pool: &SqlitePool, protocol: &str, inbound_id: i64)
    -> ApiResult<Vec<protocols::ServerUser>>
{
    // Truly-active users only (enabled + started + not expired +
    // volume left), per-user inbound selection applied; corrupt
    // extra_json / decrypt failure is a hard error. See
    // protocols::active_server_users.
    protocols::active_server_users(pool, protocol, Some(inbound_id)).await
}

fn singbox_inbound(ib: &Inbound, users: &[protocols::ServerUser]) -> Result<Value, String> {
    if ib.transport == "xhttp" {
        return Err(format!("inbound {}: xhttp needs xray engine", ib.tag));
    }
    let mut ps_map = HashMap::new();
    ps_map.insert(format!("proto_{}_transport", ib.protocol), ib.transport.clone());
    ps_map.insert(format!("proto_{}_security", ib.protocol), ib.security.clone());
    ps_map.insert(format!("proto_{}_path", ib.protocol), ib.path.clone());
    ps_map.insert(format!("proto_{}_host", ib.protocol), ib.host.clone());
    ps_map.insert(format!("proto_{}_sni", ib.protocol), ib.sni.clone());
    let ps = settings::protocol_settings(&ps_map, &ib.protocol);
    let mut cfg = protocols::server_config_with_settings(&ib.protocol, ib.port, users, "", Some(&ps))?;
    cfg["tag"] = json!(ib.tag);
    if ib.extra_str("tls_mode") == "proxy" {
        // Behind nginx: loopback only, and accept the Host nginx
        // forwards (current front domain) instead of validating
        // against a possibly stale stored inbound host. This was
        // the httpupgrade ping-but-no-traffic mismatch after a
        // domain/server move: link+nginx used the new front,
        // sing-box still expected the old host.
        cfg["listen"] = json!("127.0.0.1");
        if ib.transport == "httpupgrade" {
            if let Some(t) = cfg.get_mut("transport")
                .and_then(|t| t.as_object_mut()) {
                t.remove("host");
            }
        }
        // Reverse proxy (nginx/Altare domain) terminates TLS; the
        // core inbound is plain WS/TCP behind it. Keeping tls here
        // pointed sing-box at cert files that do not exist on such
        // hosts and broke every WS config while WireGuard (UDP,
        // direct) kept working. Client link still says security=tls.
        if let Some(o) = cfg.as_object_mut() { o.remove("tls"); }
    } else if cfg.get("tls").is_some() {
        let cert = ib.extra_str("cert_path");
        let key = ib.extra_str("key_path");
        if !cert.is_empty() { cfg["tls"]["certificate_path"] = json!(cert); }
        if !key.is_empty() { cfg["tls"]["key_path"] = json!(key); }
    }
    if ib.security == "reality" {
        cfg["tls"] = json!({"enabled": true, "server_name": ib.sni,
            "reality": {"enabled": true,
                "handshake": {"server": ib.sni, "server_port": 443},
                "private_key": ib.reality_private_key()?,
                "short_id": [ib.extra_str("reality_short_id")]}});
    }
    Ok(cfg)
}

#[cfg(test)]
fn xray_inbound(ib: &Inbound, users: &[protocols::ServerUser]) -> Result<Value, String> {
    xray_inbound_with(ib, users, &front_domain(), front_port())
}

fn xray_inbound_with(ib: &Inbound, users: &[protocols::ServerUser],
                     front: &str, front_port: i64)
    -> Result<Value, String>
{
    let clients: Vec<Value> = users.iter().map(|u| match ib.protocol.as_str() {
        "vless" if ib.security=="reality" && ib.transport=="tcp" => json!({"id": u.credential, "email": u.username, "flow":"xtls-rprx-vision"}),
        "vless" => json!({"id": u.credential, "email": u.username}),
        "vmess" => json!({"id": u.credential, "alterId": 0, "email": u.username}),
        "trojan" => json!({"password": u.credential, "email": u.username}),
        _ => json!({"password": u.credential, "email": u.username,
            "method": protocols::SS_METHOD}),
    }).collect();
    // Domain mode: nginx terminates TLS on the front domain and
    // proxies plain HTTP to the xray sidecar on loopback. Keeping
    // security=tls here pointed xray at cert files that do not
    // exist on such hosts (same trap as sing-box tls_mode=proxy);
    // the client link still says security=tls.
    let proxy_tls = ib.extra_str("tls_mode") == "proxy";
    let security = if proxy_tls { "none" } else { ib.security.as_str() };
    // Host validation must match what nginx forwards / the link
    // sends. Behind nginx that is the current front Host, so the
    // sidecar accepts any (empty host) instead of a stale stored
    // domain — the proven xhttp 404 after a front change. Direct
    // inbounds validate the effective public host from the link.
    let host = if proxy_tls { String::new() }
        else { effective_public_host(ib, "", front) };
    let mut stream = json!({"network": ib.transport, "security": security});
    match ib.transport.as_str() {
        "ws" => stream["wsSettings"] = if host.is_empty() {
            json!({"path": if ib.path.is_empty() { "/" } else { &ib.path }})
        } else {
            json!({"path": if ib.path.is_empty() { "/" } else { &ib.path },
                "headers": {"Host": host}})
        },
        "grpc" => stream["grpcSettings"] = json!({"serviceName": ib.path.trim_start_matches('/')}),
        "httpupgrade" => stream["httpupgradeSettings"] = json!({
            "path": if ib.path.is_empty() { "/" } else { &ib.path }, "host": host}),
        "xhttp" => stream["xhttpSettings"] = json!({
            "path": if ib.path.is_empty() { "/" } else { &ib.path }, "host": host,
            // Behind nginx packet-up is the only mode that
            // survives proxy buffering, and the link now carries
            // packet-up for front inbounds to match. Direct
            // inbounds keep their configured mode (link matches).
            "mode": if proxy_tls { "packet-up" }
                    else { xhttp_mode_with(ib, front, front_port) }}),
        _ => {}
    }
    if security == "tls" {
        let cert = ib.extra_str("cert_path");
        let key = ib.extra_str("key_path");
        stream["tlsSettings"] = json!({"serverName": ib.sni,
            "certificates": [{
                "certificateFile": if cert.is_empty() { "/etc/vireon/cert.pem" } else { cert },
                "keyFile": if key.is_empty() { "/etc/vireon/key.pem" } else { key }}]});
    } else if security == "reality" {
        let dest = { let d=ib.extra_str("reality_dest"); if d.is_empty() { format!("{}:443", ib.sni) } else { d.to_string() } };
        stream["realitySettings"] = json!({"show": false,
            "dest": dest, "xver": 0,
            "serverNames": [ib.sni],
            "privateKey": ib.reality_private_key()?,
            "shortIds": [ib.extra_str("reality_short_id")]});
    }
    let settings = match ib.protocol.as_str() {
        "vless" => json!({"clients": clients, "decryption": "none"}),
        "shadowsocks" => json!({"method": protocols::SS_METHOD, "clients": clients,
            "network": "tcp"}),
        _ => json!({"clients": clients}),
    };
    // Behind the reverse proxy the sidecar only needs loopback;
    // direct inbounds listen on all interfaces (allocated port).
    let listen = if proxy_tls { "127.0.0.1" } else { "0.0.0.0" };
    Ok(json!({"tag": ib.tag, "listen": listen, "port": ib.port,
        "protocol": ib.protocol, "settings": settings, "streamSettings": stream}))
}

/// xhttp mode shared by server config and client link; empty/invalid
/// extra falls back to "auto" (xray rejects an empty mode string in
/// some clients, and link/server must agree). Front kind wins over a
/// stale extra: a direct front (port != 443) never serves packet-up
/// (left over from a CDN front), and a CDN front (:443) serves
/// packet-up even before backfill writes it.
pub fn xhttp_mode_with(ib: &Inbound, front: &str, front_port: i64) -> &'static str {
    match ib.extra_str("xhttp_mode") {
        "packet-up" if front_port != 443 => "auto",
        "packet-up" => "packet-up",
        "stream-up" => "stream-up",
        "stream-one" => "stream-one",
        _ if cdn_front(front, front_port) => "packet-up",
        _ => "auto",
    }
}
pub fn xhttp_mode(ib: &Inbound) -> &'static str {
    xhttp_mode_with(ib, &front_domain(), front_port())
}

/// Inbounds served by the xray sidecar instead of sing-box.
/// sing-box has no xhttp transport (verified 1.14.10), so xhttp
/// inbounds must never enter the sing-box config — previously one
/// enabled xhttp inbound made the whole singbox config endpoint
/// fail and broke sync for every other protocol too.
pub fn needs_xray(ib: &Inbound) -> bool {
    ib.transport == "xhttp" || ib.security == "reality"
}

#[derive(Deserialize, Default)]
pub struct ConfigQuery { pub engine: Option<String> }

/// GET /api/inbounds/config?engine=singbox|xray — full core config for
/// all enabled inbounds plus (sing-box) the WireGuard endpoint.
/// Reality/WG private keys are included: owner/admin only, this
/// config is exactly what the core runs.
pub async fn core_config(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>,
    Query(q): Query<ConfigQuery>) -> ApiResult<Json<Value>>
{
    if !ctx.is_full() {
        return Err(ApiError::forbidden(
            "core config is owner/admin only (contains core secrets)"));
    }
    let pool = state.pool().await;
    let engine = q.engine.as_deref().unwrap_or("singbox");
    if !["singbox", "xray"].contains(&engine) {
        return Err(ApiError::bad("engine must be singbox or xray"));
    }
    let mut inbounds = vec![];
    let mut bridges = vec![];
    let mut sidecar = vec![];
    let mut stat_users: Vec<String> = vec![];
    let mut stat_inbounds: Vec<String> = vec![];
    // Bridges/sidecar/Hy2 metadata must name the same effective
    // front (env or entry_domain) the links dial.
    let front = effective_front_domain(&pool).await;
    let all_inbounds = list_inbounds(&pool).await;
    let settings_map = settings::get_all(&pool).await;
    let proto_enabled = |proto:&str| settings::protocol_settings(&settings_map, proto).enabled;
    // Direct SS inbound the SS-WS bridge forwards to.
    let direct_ss_port = all_inbounds.iter()
        .find(|i| i.enabled && proto_enabled(&i.protocol) && i.protocol == "shadowsocks" && i.transport == "tcp")
        .map(|i| i.port);
    for ib in all_inbounds.iter().filter(|i| i.enabled && proto_enabled(&i.protocol)) {
        // SS-WS bridge inbound: terminated by the real v2ray-plugin
        // in server mode on the host (nginx path -> bridge port ->
        // direct SS inbound), not by sing-box/xray. Excluding it
        // avoids a bogus plain-SS socket on the bridge port; deploy
        // tooling reads "bridges" and must run v2ray-plugin there —
        // a plain WS frame pump breaks mux framing / SS AEAD auth.
        if ib.extra.get("bridge").and_then(|v| v.as_bool()) == Some(true) {
            bridges.push(json!({"tag": ib.tag, "protocol": ib.protocol,
                "transport": ib.transport, "path": ib.path,
                "kind": "v2ray-plugin",
                "listen": format!("127.0.0.1:{}", ib.port),
                "upstream": direct_ss_port.map(|p| format!("127.0.0.1:{p}")),
                "server_plugin_opts": format!(
                    "server;mode=websocket;host={};path={};mux=0",
                    ss_ws_plugin_host(ib, "", &front), ib.path),
                "host": ss_ws_plugin_host(ib, "", &front),
                "public_host": effective_public_host(ib, "", &front),
                "public_port": public_port(ib)}));
            continue;
        }
        // Engine split: sing-box serves everything except xhttp;
        // the xray sidecar serves ONLY xhttp inbounds. Emitting all
        // inbounds for xray would collide with sing-box listen
        // ports, and emitting xhttp for sing-box broke the whole
        // config (one disabled-on-sandbox xhttp inbound froze sync).
        if engine == "xray" && !needs_xray(ib) { continue; }
        if engine == "singbox" && needs_xray(ib) {
            sidecar.push(json!({"tag": ib.tag, "protocol": ib.protocol,
                "transport": ib.transport, "path": ib.path,
                "kind": "xray", "listen": format!("127.0.0.1:{}", ib.port),
                "public_host": effective_public_host(ib, "", &front),
                "public_port": public_port(ib)}));
            continue;
        }
        let users = users_for(&pool, &ib.protocol, ib.id).await?;
        for u in &users {
            if !stat_users.contains(&u.username) { stat_users.push(u.username.clone()); }
        }
        stat_inbounds.push(ib.tag.clone());
        if engine == "xray" {
            inbounds.push(xray_inbound_with(ib, &users, &front, front_port()).map_err(ApiError::internal)?);
        }
        else { inbounds.push(singbox_inbound(ib, &users).map_err(ApiError::bad)?); }
    }
    // Hysteria2 sync metadata (singbox only): effective dial
    // host (IP, not the proxy domain), SNI, cert paths and pin,
    // so sync_inbounds.py can mint/verify the cert and pin
    // instead of a manual host step that was easy to skip.
    let mut hy2_meta = Value::Null;
    let cfg = if engine == "xray" {
        json!({"log": {"loglevel": "warning"}, "inbounds": inbounds,
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]})
    } else {
        // Include telemetry endpoints: a sync that replaces
        // singbox.json with this output must not silently drop
        // clash_api/v2ray_api (that killed per-user counting and
        // online presence). Loopback only; clash secret comes from
        // the clash_secret setting when configured (encrypted at
        // rest), matching the agent secret file.
        let map = settings::get_all(&pool).await;
        // WireGuard is a sing-box endpoint, not an inbound, so it
        // never came from the inbounds table: without this the host
        // kept a hand-maintained endpoint whose peers went stale
        // (disabled/expired users kept connecting). Peers are the
        // truly-active users only. WG disabled => explicit empty
        // endpoints[] so sync removes the host endpoint instead of
        // preserving it.
        let wg_ps = settings::protocol_settings(&map, "wireguard");
        let endpoints = if wg_ps.enabled {
            let wg_users = protocols::active_server_users(
                &pool, "wireguard", None).await?;
            for u in &wg_users {
                if !stat_users.contains(&u.username) {
                    stat_users.push(u.username.clone());
                }
            }
            let wg_priv = settings::wg_server_private(&pool).await
                .map_err(ApiError::internal)?;
            vec![protocols::wireguard_endpoint(
                wg_ps.port, &wg_users, &wg_priv, wg_ps.mtu)
                .map_err(ApiError::bad)?]
        } else { vec![] };
        // Hysteria2 (gated): sing-box inbound from protocol
        // settings, NOT the inbounds table. Emitted only when the
        // protocol is enabled (verified gate controls subscription
        // links, not the core: the admin must be able to run the
        // core for the real phone test before verifying). Active
        // users only; stats users+inbound included like WG.
        let hy2_ps = settings::protocol_settings(&map, "hysteria2");
        if hy2_ps.enabled {
            let hy2_users = protocols::active_server_users(
                &pool, "hysteria2", None).await?;
            for u in &hy2_users {
                if !stat_users.contains(&u.username) {
                    stat_users.push(u.username.clone());
                }
            }
            let hy2_inbound = protocols::server_config_with_settings(
                "hysteria2", hy2_ps.port, &hy2_users, "", Some(&hy2_ps))
                .map_err(ApiError::bad)?;
            protocols::validate_server_config("hysteria2", &hy2_inbound)
                .map_err(ApiError::internal)?;
            stat_inbounds.push("hysteria2-in".to_string());
            inbounds.push(hy2_inbound);
            let (cert_path, key_path) =
                settings::hysteria2_cert_paths(&hy2_ps);
            let global_host = map.get("host").cloned().unwrap_or_default();
            let entry_ip = map.get("entry_public_ip").cloned()
                .unwrap_or_default();
            let dial_host = protocols::direct_endpoint_host(
                &hy2_ps.host, &global_host, &front, &entry_ip);
            let mut warnings: Vec<String> = vec![];
            if protocols::is_go_altare_host(&dial_host) {
                warnings.push("hysteria2 dial host is a                     go.altare.global proxy domain: UDP will not                     reach the core; set the Hysteria2 host or                     entry_public_ip to the host IP".into());
            }
            if hy2_ps.sni.trim().is_empty() {
                warnings.push("hysteria2 SNI empty: set sni to the                     cert name (sync cannot mint/verify the cert                     without it)".into());
            }
            if hy2_ps.insecure && hy2_ps.pinned_ca256.is_empty() {
                warnings.push("hysteria2 pinned_ca256 empty: sync                     reports the core cert fingerprint; set it in                     the panel or Xray clients block the node".into());
            }
            if hy2_users.is_empty() {
                warnings.push("hysteria2 enabled but no active user                     has it enabled: core runs with no users, every                     client auth fails".into());
            }
            hy2_meta = json!({
                "enabled": true, "verified": hy2_ps.hysteria2_verified,
                "host": dial_host, "port": hy2_ps.port,
                "sni": hy2_ps.sni, "insecure": hy2_ps.insecure,
                "pinned_ca256": hy2_ps.pinned_ca256,
                "cert_path": cert_path, "key_path": key_path,
                "obfs_enabled": !hy2_ps.obfs_password.is_empty(),
                "users": hy2_users.len(), "warnings": warnings,
            });
        }
        let clash_secret = secrets::decrypt_secret(
            map.get("clash_secret").map(|s| s.as_str()).unwrap_or(""))
            .unwrap_or_default();
        let mut clash = json!({"external_controller": "127.0.0.1:9090"});
        if !clash_secret.is_empty() { clash["secret"] = json!(clash_secret); }
        json!({"log": {"level": "warning"}, "inbounds": inbounds,
            "endpoints": endpoints,
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"},
            "experimental": {
                "clash_api": clash,
                "v2ray_api": {"listen": "127.0.0.1:10085",
                    "stats": {"enabled": true,
                        "inbounds": stat_inbounds,
                        "outbounds": ["direct"],
                        "users": stat_users}}}})
    };
    // Defense in depth (2026-12-20 outage): a host sync script once
    // copied enc:-encrypted DB credentials into singbox.json and
    // every TCP config failed auth. Generated config must never
    // contain ciphertext; fail loudly instead of emitting it.
    if cfg.to_string().contains(secrets::ENC_PREFIX) {
        return Err(ApiError::internal(
            "generated core config contains encrypted credentials; refusing"));
    }
    let xray_required = !sidecar.is_empty()
        || (engine == "xray" && !inbounds.is_empty());
    Ok(Json(json!({"engine": engine, "config": cfg, "bridges": bridges,
        "sidecar": sidecar, "xray_required": xray_required,
        "hysteria2": hy2_meta})))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ib(protocol: &str, transport: &str, security: &str) -> Inbound {
        Inbound { id: 1, tag: "t".into(), name: "".into(), protocol: protocol.into(),
            transport: transport.into(), security: security.into(), port: 443,
            path: "/p".into(), host: "cdn.example.com".into(), sni: "cdn.example.com".into(),
            enabled: true, extra: json!({"reality_public_key": "PUBKEY",
                "reality_private_key": "PRIV", "reality_short_id": "ab12"}) }
    }
    #[test]
    fn all_transports_links_and_configs() {
        let geo = geo::GeoInfo::default();
        for proto in ["vless", "vmess", "trojan"] {
            for tr in TRANSPORTS {
                let cred = if proto == "trojan" { "pw123".to_string() }
                    else { uuid::Uuid::new_v4().to_string() };
                let link = inbound_link(&ib(proto, tr, "tls"), &cred, &json!({}),
                    "example.com", &geo).unwrap();
                protocols::validate_link(proto, &link).unwrap();
                if proto != "vmess" { assert!(link.contains(&format!("type={tr}")), "{link}"); }
                let users = vec![protocols::ServerUser { username: "a".into(),
                    credential: cred, extra: json!({}) }];
                let x = xray_inbound(&ib(proto, tr, "tls"), &users).unwrap();
                assert_eq!(x["streamSettings"]["network"], tr);
                if tr == "xhttp" {
                    assert!(singbox_inbound(&ib(proto, tr, "tls"), &users).is_err());
                    assert!(x["streamSettings"]["xhttpSettings"].is_object());
                } else {
                    let s = singbox_inbound(&ib(proto, tr, "tls"), &users).unwrap();
                    if tr != "tcp" { assert_eq!(s["transport"]["type"], tr); }
                }
            }
        }
        // SS tcp/none + reality link params
        let link = inbound_link(&ib("shadowsocks", "tcp", "none"), "pw", &json!({}),
            "example.com", &geo).unwrap();
        assert!(link.starts_with("ss://") && !link.contains("plugin="), "{link}");
        // SS ws: DB port/host/path must land in the link + plugin opts
        let mut ss = ib("shadowsocks", "ws", "tls");
        ss.port = 25235; ss.host = "cz.example.com".into();
        ss.path = "/vireon-ss".into(); ss.sni = "cdn.example.com".into();
        let link = inbound_link(&ss, "pw", &json!({}), "example.com", &geo).unwrap();
        assert!(link.contains("@cz.example.com:25235/?plugin="), "{link}");
        let plugin = link.split("plugin=").nth(1).unwrap()
            .split('#').next().unwrap().replace("%3B", ";").replace("%3D", "=");
        assert_eq!(plugin,
            // Plugin host = dial domain (nginx SNI/Host routing),
            // not the differing stored sni.
            "v2ray-plugin;mode=websocket;host=cz.example.com;path=%2Fvireon-ss;mux=0;tls");
        protocols::validate_link("shadowsocks", &link).unwrap();
        let cred = uuid::Uuid::new_v4().to_string();
        let link = inbound_link(&ib("vless", "tcp", "reality"), &cred, &json!({}),
            "example.com", &geo).unwrap();
        assert!(link.contains("security=reality") && link.contains("flow=xtls-rprx-vision") && link.contains("pbk=PUBKEY")
            && link.contains("sid=ab12"), "{link}");
        // private key masked in API json
        assert_eq!(ib("vless", "tcp", "reality").to_json()["extra"]["reality_private_key"], "***");
    }
    #[test]
    fn cdn_xhttp_packet_up_and_reality_autokey() {
        let geo=geo::GeoInfo::default(); let cred=uuid::Uuid::new_v4().to_string();
        let mut x=ib("vless","xhttp","tls"); x.path="/xh".into();
        let link=inbound_link_cdn(&x,&cred,&json!({}),&geo,"185.143.235.122","cdn.example.com").unwrap();
        assert!(link.contains("@185.143.235.122:443")&&link.contains("type=xhttp")&&link.contains("mode=packet-up")&&link.contains("sni=cdn.example.com")&&link.contains("host=cdn.example.com"),"{link}");
        let body=InboundBody{protocol:Some("vless".into()),transport:Some("tcp".into()),security:Some("reality".into()),port:Some(27977),sni:Some("www.microsoft.com".into()),extra:Some(json!({})),..Default::default()};
        let v=validate(&body,None,"").unwrap();
        assert!(!v.9["reality_public_key"].as_str().unwrap().is_empty());
        assert!(!v.9["reality_private_key"].as_str().unwrap().is_empty());
        assert_eq!(v.9["reality_dest"],"www.microsoft.com:443");
        assert!(needs_xray(&ib("vless","tcp","reality")));
    }
    #[test]
    fn public_port_and_proxy_tls() {
        // Behind Altare domain: listen 11001 locally, clients dial
        // domain:443, nginx terminates TLS.
        let geo = geo::GeoInfo::default();
        let mut v = ib("vless", "ws", "tls");
        v.port = 11001; v.host = "panel.example.com".into();
        v.sni = "panel.example.com".into(); v.path = "/vireon-vless".into();
        v.extra = json!({"public_port": 443, "tls_mode": "proxy"});
        let cred = uuid::Uuid::new_v4().to_string();
        let link = inbound_link(&v, &cred, &json!({}), "example.com", &geo).unwrap();
        assert!(link.contains("@panel.example.com:443?"), "{link}");
        assert!(link.contains("security=tls"), "{link}");
        let users = vec![protocols::ServerUser { username: "a".into(),
            credential: cred, extra: json!({}) }];
        let cfg = singbox_inbound(&v, &users).unwrap();
        assert_eq!(cfg["listen_port"], 11001);
        assert!(cfg.get("tls").is_none(), "proxy terminates TLS: {cfg}");
        assert_eq!(cfg["transport"]["path"], "/vireon-vless");
        // Invalid public_port / tls_mode rejected at validation.
        let bad = InboundBody { extra: Some(json!({"public_port": 70000})),
            ..Default::default() };
        assert!(validate(&bad, None, "").is_err());
        let bad = InboundBody { extra: Some(json!({"tls_mode": "banana"})),
            ..Default::default() };
        assert!(validate(&bad, None, "").is_err());
    }
    #[test]
    fn ss_ws_iran_fallback() {
        // Direct SS only -> fallback WS inbound on domain:443.
        let mut direct = ib("shadowsocks", "tcp", "none");
        direct.port = 25404; direct.host = "195.0.2.1".into();
        let fb = ss_ws_fallback(&[direct.clone()], "panel.example.com").unwrap();
        assert_eq!(fb.tag, "shadowsocks-ws");
        // Neutral random path, no product/protocol string.
        assert!(fb.path.starts_with("/api/v1/"), "{}", fb.path);
        assert!(!fb.path.contains("vireon"), "{}", fb.path);
        // Host must terminate WS with real v2ray-plugin (mux
        // framing), never a plain WS pump into the SS inbound.
        assert_eq!(fb.extra["bridge_kind"], "v2ray-plugin");
        let geo = geo::GeoInfo::default();
        let link = inbound_link(&fb, "pw", &json!({}), "x", &geo).unwrap();
        assert!(link.contains("@panel.example.com:443/?plugin="), "{link}");
        assert!(link.contains("v2ray-plugin"), "{link}");
        assert!(link.contains("Shadowsocks%20WS"), "{link}");
        protocols::validate_link("shadowsocks", &link).unwrap();
        // No fallback when WS already exists or domain is an IP.
        assert!(ss_ws_fallback(&[direct.clone(), fb], "panel.example.com").is_none());
        assert!(ss_ws_fallback(&[direct], "195.0.2.1").is_none());
    }
    #[test]
    fn domain_mode_auto_port_path_and_nginx() {
        let mut a = ib("vless", "ws", "tls");
        a.id = 1; a.tag = "vless-ws-11001".into(); a.port = 11001;
        a.path = "/vireon-vless-abc123".into();
        a.extra = json!({"mode": "domain", "public_port": 443,
            "public_host": "panel.example.com", "tls_mode": "proxy"});
        let mut legacy = ib("vmess", "ws", "tls");
        legacy.id = 2; legacy.tag = "vmess-in".into(); legacy.port = 11002;
        legacy.path = "/vireon-vmess".into();
        legacy.extra = json!({"public_port": 443, "tls_mode": "proxy"});
        let mut xh = ib("vless", "xhttp", "tls");
        xh.id = 3; xh.tag = "vless-xhttp".into(); xh.port = 11003;
        xh.path = "/vireon-vless-xh1".into();
        xh.extra = json!({"mode": "domain"});
        let all = vec![a.clone(), legacy, xh];
        // auto port skips used + listening
        assert_eq!(auto_internal_port(&all, &BTreeSet::from([11004])), Some(11005));
        // unique path avoids collision
        let p = unique_domain_path(&all, "vless", "abc123");
        assert_ne!(p, "/vireon-vless-abc123");
        assert!(valid_domain_path(&p));
        assert!(!valid_domain_path("/../etc"));
        assert!(!valid_domain_path("/a b"));
        // nginx conf: ALL domain inbounds, incl. legacy tls_mode=proxy
        // rows without extra.mode (they used to vanish on regen).
        let conf = nginx_routes_conf(&all);
        assert!(conf.contains("location = /vireon-vless-abc123"), "{conf}");
        assert!(conf.contains("proxy_pass http://127.0.0.1:11001"), "{conf}");
        assert!(conf.contains("location /vireon-vless-xh1"), "{conf}");
        assert!(conf.contains("location = /vireon-vmess"), "{conf}");
        // subscription link is domain:443 with the unique path
        let geo = geo::GeoInfo::default();
        let cred = uuid::Uuid::new_v4().to_string();
        let link = inbound_link(&a, &cred, &json!({}), "x", &geo).unwrap();
        assert!(link.contains("@panel.example.com:443?"), "{link}");
        assert!(link.contains("path=%2Fvireon-vless-abc123"), "{link}");
        // disabled domain inbound drops out of nginx conf
        let mut off = a.clone(); off.enabled = false;
        assert!(nginx_location_blocks(&nginx_routes_conf(&[off])).is_empty());
        // xhttp domain inbound -> xray sidecar: loopback, plain HTTP
        // behind nginx (tls_mode=proxy), mode packet-up on BOTH
        // server and link; link domain:443.
        let mut xh = ib("vless", "xhttp", "tls");
        xh.tag = "vless-xhttp".into(); xh.port = 11006;
        xh.host = "panel.example.com".into(); xh.sni = "panel.example.com".into();
        xh.path = "/vireon-vless-xh9".into();
        xh.extra = json!({"mode": "domain", "public_port": 443,
            "public_host": "panel.example.com", "tls_mode": "proxy"});
        assert!(needs_xray(&xh));
        let cred = uuid::Uuid::new_v4().to_string();
        let users = vec![protocols::ServerUser { username: "a".into(),
            credential: cred.clone(), extra: json!({}) }];
        let x = xray_inbound(&xh, &users).unwrap();
        assert_eq!(x["listen"], "127.0.0.1");
        assert_eq!(x["port"], 11006);
        assert_eq!(x["streamSettings"]["security"], "none");
        assert_eq!(x["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
        assert_eq!(x["streamSettings"]["xhttpSettings"]["host"], "");
        assert_eq!(x["streamSettings"]["xhttpSettings"]["path"], "/vireon-vless-xh9");
        assert_eq!(x["settings"]["clients"][0]["id"], cred);
        let link = inbound_link(&xh, &cred, &json!({}), "x", &geo).unwrap();
        assert!(link.contains("@panel.example.com:443?"), "{link}");
        assert!(link.contains("type=xhttp") && link.contains("mode=packet-up")
            && link.contains("security=tls"), "{link}");
        protocols::validate_link("vless", &link).unwrap();
    }

    #[test]
    fn domain_inbound_empty_public_port_regression() {
        // 2026-12-21 outage: httpupgrade/grpc/SS-WS domain inbounds
        // had empty public_port -> sub links carried internal ports
        // (11011-11013, 11005) and nginx regen came back empty,
        // wiping manual locations. All must resolve to domain:443
        // and appear in generated routes.
        let geo = geo::GeoInfo::default();
        let cred = uuid::Uuid::new_v4().to_string();
        let mut hu = ib("vless", "httpupgrade", "tls");
        hu.tag = "vless-httpupgrade".into(); hu.port = 11012;
        hu.host = "panel.example.com".into(); hu.sni = "panel.example.com".into();
        hu.path = "/vireon-vless-httpupgrade".into(); hu.extra = json!({});
        let mut gr = ib("vless", "grpc", "tls");
        gr.tag = "vless-grpc".into(); gr.port = 11013;
        gr.host = "panel.example.com".into(); gr.sni = "panel.example.com".into();
        gr.path = "/vireon-vless-grpc".into(); gr.extra = json!({});
        let mut ss = ib("shadowsocks", "ws", "tls");
        ss.tag = "shadowsocks-ws".into(); ss.name = "WS".into(); ss.port = 11005;
        ss.host = "panel.example.com".into(); ss.sni = "panel.example.com".into();
        ss.path = "/vireon-ss".into();
        ss.extra = json!({"bridge": true, "bridge_kind": "v2ray-plugin"});
        let mut xh = ib("vless", "xhttp", "tls");
        xh.tag = "vless-xhttp".into(); xh.port = 11011;
        xh.host = "panel.example.com".into(); xh.sni = "panel.example.com".into();
        xh.path = "/vireon-vless-xhttp".into(); xh.extra = json!({});
        for (ibx, credx) in [(&hu, cred.as_str()), (&gr, cred.as_str()),
                             (&ss, "pw"), (&xh, cred.as_str())] {
            assert!(is_domain_inbound(ibx), "{}", ibx.tag);
            assert_eq!(public_port(ibx), 443, "{}", ibx.tag);
            let link = inbound_link(ibx, credx, &json!({}), "x", &geo).unwrap();
            assert!(link.contains("@panel.example.com:443"), "{link}");
            assert!(!link.contains(&format!(":{}", ibx.port)), "{link}");
        }
        let conf = nginx_routes_conf(&[hu, gr, ss, xh]);
        for path in ["/vireon-vless-httpupgrade", "/vireon-vless-grpc",
                     "/vireon-ss", "/vireon-vless-xhttp"] {
            assert!(conf.contains(path), "{path} missing: {conf}");
        }
        assert!(conf.contains("grpc_pass grpc://127.0.0.1:11013"), "{conf}");
        // grpc/xhttp must be PREFIX locations (clients append
        // sub-paths: /<serviceName>/Tun, xhttp sessions); exact
        // locations never match and the request hits the decoy
        // (live 2026-12-22). ws/httpupgrade stay exact.
        assert!(conf.contains("location /vireon-vless-grpc {"), "{conf}");
        // Plus the bare-path shim: exact location rewriting the
        // slash-bearing-serviceName bare POST to <path>/Tun
        // (vmess-grpc 404, live 2026-12-22).
        assert!(conf.contains("location = /vireon-vless-grpc {"), "{conf}");
        assert!(conf.contains(
            "grpc_pass grpc://127.0.0.1:11013/vireon-vless-grpc/Tun;"),
            "{conf}");
        assert!(conf.contains("location /vireon-vless-xhttp {"), "{conf}");
        assert!(!conf.contains("location = /vireon-vless-xhttp"), "{conf}");
        assert!(conf.contains("location = /vireon-vless-httpupgrade {"), "{conf}");
        assert!(conf.contains("location = /vireon-ss {"), "{conf}");
        assert!(conf.contains("proxy_pass http://127.0.0.1:11012"), "{conf}");
        assert!(conf.contains("proxy_pass http://127.0.0.1:11005"), "{conf}");
        assert!(conf.contains("proxy_pass http://127.0.0.1:11011"), "{conf}");
        // Direct allocated-port SS ws is NOT domain topology.
        let mut direct = ib("shadowsocks", "ws", "tls");
        direct.port = 25235; direct.host = "cz.example.com".into();
        direct.path = "/vireon-ss".into(); direct.extra = json!({});
        assert!(!is_domain_inbound(&direct));
        assert_eq!(public_port(&direct), 25235);
        // Create/edit normalization forces mode/public_port=443.
        let body = InboundBody { protocol: Some("vless".into()),
            transport: Some("httpupgrade".into()), security: Some("tls".into()),
            port: Some(11012), path: Some("/vireon-vless-httpupgrade".into()),
            host: Some("panel.example.com".into()),
            extra: Some(json!({})), ..Default::default() };
        let v = validate(&body, None, "").unwrap();
        assert_eq!(v.9["mode"], "domain");
        assert_eq!(v.9["public_port"], 443);
        assert_eq!(v.9["public_host"], "panel.example.com");
        assert_eq!(v.9["tls_mode"], "proxy");
    }

    #[test]
    fn httpupgrade_nginx_blanks_sec_websocket_headers() {
        // 2026-12-21 sandbox: Xray/ZedSecure httpupgrade clients send
        // Sec-WebSocket-Key; sing-box httpupgrade 404s on it. Only
        // the httpupgrade block blanks Sec-WebSocket-*; ws keeps them.
        let mut hu = ib("vless", "httpupgrade", "tls");
        hu.tag = "vless-httpupgrade".into(); hu.port = 11012;
        hu.host = "panel.example.com".into();
        hu.path = "/api/v1/hu1234".into(); hu.extra = json!({});
        let mut ws = ib("vless", "ws", "tls");
        ws.tag = "vless-ws".into(); ws.port = 11001;
        ws.host = "panel.example.com".into();
        ws.path = "/api/v1/ws1234".into();
        ws.extra = json!({"mode": "domain", "tls_mode": "proxy"});
        let conf = nginx_routes_conf(&[hu, ws]);
        let blocks = nginx_location_blocks(&conf);
        let block = |path: &str| blocks.iter()
            .find(|(p, _, _, _)| p == path)
            .map(|(_, b, _, _)| b.clone())
            .unwrap_or_else(|| panic!("{path} missing: {conf}"));
        let hu_block = block("/api/v1/hu1234");
        for h in ["Sec-WebSocket-Key", "Sec-WebSocket-Version",
                  "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions"] {
            assert!(hu_block.contains(
                &format!("proxy_set_header {h} \"\";")),
                "{h} not blanked: {hu_block}");
        }
        let ws_block = block("/api/v1/ws1234");
        assert!(!ws_block.contains("Sec-WebSocket"),
            "ws block must keep Sec-WebSocket-*: {ws_block}");
    }

    #[test]
    fn front_port_direct_25235_xhttp_stays_auto() {
        assert_eq!(parse_front_port(None), 443);
        assert_eq!(parse_front_port(Some("")), 443);
        assert_eq!(parse_front_port(Some("25235")), 25235);
        assert_eq!(parse_front_port(Some(" 25235 ")), 25235);
        assert_eq!(parse_front_port(Some("0")), 443);
        assert_eq!(parse_front_port(Some("70000")), 443);
        assert_eq!(parse_front_port(Some("abc")), 443);
        assert!(cdn_front("front.example.com", 443));
        assert!(!cdn_front("front.example.com", 25235));
        assert!(!cdn_front("", 443));

        // Domain xhttp row written under a CDN front (public_port
        // 443, packet-up): under a direct front it dials 25235 and
        // xhttp is auto on both link and server side.
        let mut xh = ib("vless", "xhttp", "tls");
        xh.port = 11011; xh.host = "front.example.com".into();
        xh.sni = "front.example.com".into();
        xh.path = "/api/v1/abc123".into();
        xh.extra = json!({"mode": "domain", "public_port": 443,
            "public_host": "front.example.com", "tls_mode": "proxy",
            "xhttp_mode": "packet-up"});
        assert!(is_domain_inbound_with(&xh, 25235));
        assert_eq!(public_port_with(&xh, 25235), 25235);
        assert_eq!(public_port_with(&xh, 443), 443);
        assert_eq!(xhttp_mode_with(&xh, "front.example.com", 25235), "auto");
        assert_eq!(xhttp_mode_with(&xh, "front.example.com", 443), "packet-up");
        // Unset mode: CDN front forces packet-up, direct stays auto.
        xh.extra = json!({"mode": "domain", "tls_mode": "proxy"});
        assert_eq!(xhttp_mode_with(&xh, "front.example.com", 443), "packet-up");
        assert_eq!(xhttp_mode_with(&xh, "front.example.com", 25235), "auto");
        assert_eq!(xhttp_mode_with(&xh, "", 25235), "auto");
        // Manual stream choice is not overridden by a direct front.
        xh.extra = json!({"mode": "domain", "xhttp_mode": "stream-up"});
        assert_eq!(xhttp_mode_with(&xh, "front.example.com", 25235), "stream-up");

        // Normalization (backfill + create/edit share this):
        // direct front rewrites public_port and resets packet-up.
        let mut extra = json!({"xhttp_mode": "packet-up"});
        normalize_domain_extra(&mut extra, "vless", "xhttp",
            "panel.example.com", "front.example.com", 25235);
        assert_eq!(extra["public_port"], 25235);
        assert_eq!(extra["public_host"], "front.example.com");
        assert_eq!(extra["front"], "direct");
        assert_eq!(extra["xhttp_mode"], "auto");
        // CDN front keeps packet-up.
        let mut extra = json!({});
        normalize_domain_extra(&mut extra, "vless", "xhttp",
            "panel.example.com", "front.example.com", 443);
        assert_eq!(extra["public_port"], 443);
        assert_eq!(extra["front"], "cloudflare");
        assert_eq!(extra["xhttp_mode"], "packet-up");
        // Direct front without a front domain: still 25235 + auto.
        let mut extra = json!({"xhttp_mode": "packet-up"});
        normalize_domain_extra(&mut extra, "vless", "ws",
            "panel.example.com", "", 25235);
        assert_eq!(extra["public_port"], 25235);
        assert_eq!(extra["public_host"], "panel.example.com");
        // A direct allocated-port inbound is untouched by front port.
        let mut direct = ib("shadowsocks", "ws", "tls");
        direct.port = 25404; direct.host = "cz.example.com".into();
        direct.path = "/api/v1/ss1234".into(); direct.extra = json!({});
        assert!(!is_domain_inbound_with(&direct, 25235));
        assert_eq!(public_port_with(&direct, 25235), 25404);
    }

    #[test]
    fn neutral_paths_and_no_panel_in_front_routes() {
        // New domain inbounds: neutral /api/v1/<random>, no
        // product/protocol strings in the path.
        let p = unique_domain_path(&[], "vless", "a1b2c3");
        assert_eq!(p, "/api/v1/a1b2c3");
        assert!(!p.contains("vireon") && !p.contains("vless"));
        // Generated front routes contain ONLY inbound paths: no
        // panel/admin/root location is ever exposed via the front.
        let mut a = ib("vless", "ws", "tls");
        a.tag = "vless-ws-11001".into(); a.port = 11001;
        a.host = "front.example.com".into(); a.path = "/api/v1/a1b2c3".into();
        a.extra = json!({"mode": "domain", "tls_mode": "proxy"});
        let mut xh = ib("vless", "xhttp", "tls");
        xh.tag = "vless-xhttp-11011".into(); xh.port = 11011;
        xh.host = "front.example.com".into(); xh.path = "/api/v1/d4e5f6".into();
        xh.extra = json!({"mode": "domain", "tls_mode": "proxy"});
        let conf = nginx_routes_conf(&[a, xh]);
        assert!(conf.contains("location = /api/v1/a1b2c3"), "{conf}");
        assert!(conf.contains("location /api/v1/d4e5f6"), "{conf}");
        for bad in ["location / ", "location = / ", "location /admin",
                    "location /api/admin", "location /panel"] {
            assert!(!conf.contains(bad), "{bad} in {conf}");
        }
        // Every generated location is an inbound path, nothing else.
        let locs = nginx_location_blocks(&conf);
        assert_eq!(locs.len(), 2, "{conf}");
        assert!(locs.iter().all(|(path, _, _, _)| path.starts_with("/api/v1/")));
    }

    #[test]
    fn nginx_merge_preserves_manual_locations() {
        let existing = "# Generated by AZARAKHSH - do not edit.\n\
            # old-tag vless ws -> 127.0.0.1:11001\n\
            location = /old-generated { proxy_pass http://127.0.0.1:11001; }\n\
            location = /manual-route {\n    proxy_pass http://127.0.0.1:11012;\n}\n\
            location /custom/ { proxy_pass http://127.0.0.1:9999; }\n";
        let mut hu = ib("vless", "httpupgrade", "tls");
        hu.tag = "vless-httpupgrade".into(); hu.port = 11012;
        hu.host = "panel.example.com".into();
        hu.path = "/vireon-vless-httpupgrade".into(); hu.extra = json!({});
        let generated = nginx_routes_conf(&[hu]);
        let merged = merge_nginx_routes(existing, &generated);
        assert!(merged.contains("/vireon-vless-httpupgrade"), "{merged}");
        assert!(merged.contains("/manual-route"), "{merged}");
        assert!(merged.contains("/custom/"), "{merged}");
        // Stale generated route is dropped, not preserved.
        assert!(!merged.contains("/old-generated"), "{merged}");
        // Empty generation must not wipe manual locations.
        let merged = merge_nginx_routes(existing, &nginx_routes_conf(&[]));
        assert!(merged.contains("/manual-route"), "{merged}");
        assert!(!merged.contains("/old-generated"), "{merged}");
        // Idempotent: merging merged output again changes nothing
        // material (manual blocks survive exactly once).
        let again = merge_nginx_routes(&merged, &nginx_routes_conf(&[]));
        assert_eq!(again.matches("/manual-route").count(), 1, "{again}");
    }

    #[test]
    fn grpc_new_inbound_path_is_slash_free_service_name() {
        // serviceName = path minus leading '/': a slash in it made
        // clients POST the bare path without /Tun -> core 404
        // (vmess-grpc, live 2026-12-22). New grpc inbounds get a
        // single-segment path; other transports keep /api/v1/.
        let p = unique_domain_path(&[], "grpc", "a1b2c3");
        assert_eq!(p, "/api-a1b2c3");
        assert!(!p[1..].contains('/'), "{p}");
        assert_eq!(unique_domain_path(&[], "ws", "a1b2c3"), "/api/v1/a1b2c3");
        assert_eq!(unique_domain_path(&[], "xhttp", "a1b2c3"),
            "/api/v1/a1b2c3");
    }

    #[test]
    fn nginx_merge_preserves_manual_exact_beside_generated_prefix() {
        // Merge keys on (exact, path): a hand-written exact
        // location must survive regeneration when the generated
        // route for the same path is only a prefix (and vice
        // versa), while a manual copy of a generated block (same
        // modifier + path) is replaced, never duplicated.
        let mut xh = ib("vless", "xhttp", "tls");
        xh.tag = "vless-xhttp".into(); xh.port = 11011;
        xh.host = "panel.example.com".into();
        xh.path = "/api/v1/xh1234".into(); xh.extra = json!({});
        let generated = nginx_routes_conf(&[xh]);
        let existing = "location = /api/v1/xh1234 {\n\
            proxy_pass http://127.0.0.1:9999;\n}\n";
        let merged = merge_nginx_routes(existing, &generated);
        assert!(merged.contains("location = /api/v1/xh1234"), "{merged}");
        assert!(merged.contains("location /api/v1/xh1234 {"), "{merged}");
        assert!(merged.contains("127.0.0.1:9999"), "{merged}");
        // Manual exact shim for a grpc path the generator now
        // shims itself: generated wins, exactly one exact block.
        let mut gr = ib("vmess", "grpc", "tls");
        gr.tag = "vmess-grpc".into(); gr.port = 11007;
        gr.host = "panel.example.com".into();
        gr.path = "/api/v1/gr1234".into(); gr.extra = json!({});
        let generated = nginx_routes_conf(&[gr]);
        let existing = "location = /api/v1/gr1234 {\n\
            grpc_pass grpc://127.0.0.1:9999/api/v1/gr1234/Tun;\n}\n";
        let merged = merge_nginx_routes(existing, &generated);
        assert_eq!(merged.matches("location = /api/v1/gr1234").count(), 1,
            "{merged}");
        assert!(merged.contains(
            "grpc_pass grpc://127.0.0.1:11007/api/v1/gr1234/Tun;"),
            "{merged}");
        assert!(!merged.contains("9999"), "{merged}");
    }

    #[test]
    fn validation_combos() {
        let ok = InboundBody { protocol: Some("shadowsocks".into()),
            transport: Some("ws".into()), security: Some("tls".into()),
            port: Some(25235), path: Some("/vireon-ss".into()),
            host: Some("cz.example.com".into()), ..Default::default() };
        let v = validate(&ok, None, "").unwrap();
        assert_eq!(v.4, 25235);
        let bad = InboundBody { protocol: Some("shadowsocks".into()),
            transport: Some("grpc".into()), ..Default::default() };
        assert!(validate(&bad, None, "").is_err());
        let bad = InboundBody { protocol: Some("shadowsocks".into()),
            transport: Some("tcp".into()), security: Some("tls".into()),
            ..Default::default() };
        assert!(validate(&bad, None, "").is_err());
        let bad = InboundBody { protocol: Some("hysteria2".into()), ..Default::default() };
        assert!(validate(&bad, None, "").is_err());
        // Reality with empty keys auto-generates them now.
        let ok = InboundBody { security: Some("reality".into()), ..Default::default() };
        assert!(validate(&ok, None, "").is_ok());
    }
    #[test]
    fn port_detection_and_conflicts() {
        let tcp = "  sl  local_address rem_address   st\n\
                   0: 00000000:01BB 00000000:0000 0A\n\
                   1: 0100007F:2AF8 00000000:0000 01\n";
        assert_eq!(parse_proc_net_ports(tcp, true),
                   BTreeSet::from([443]));
        let udp = "  sl  local_address rem_address   st\n\
                   0: 00000000:629B 00000000:0000 07\n";
        assert_eq!(parse_proc_net_ports(udp, false),
                   BTreeSet::from([25243]));
        assert_eq!(parse_allocated_ports("25167, 25235/tcp 25404 99999 x"),
                   BTreeSet::from([25167, 25235, 25404]));
        let mut used_ib = ib("shadowsocks", "tcp", "none");
        used_ib.id = 7; used_ib.tag = "ss".into(); used_ib.port = 25404;
        assert_eq!(port_conflict(&[used_ib.clone()], 25404, true, None),
                   Some("ss".into()));
        assert!(port_conflict(&[used_ib.clone()], 25404, true, Some(7)).is_none());
        assert!(port_conflict(&[used_ib.clone()], 25404, false, None).is_none());
        let v = classify_ports(&BTreeSet::from([25167, 25404]),
            &BTreeSet::from([443, 25404]), &[used_ib], |p| p == 8443);
        let avail: Vec<i64> = v["available"].as_array().unwrap().iter()
            .map(|a| a["port"].as_i64().unwrap()).collect();
        assert_eq!(avail, vec![8443, 25167]);
        assert_eq!(v["available"][1]["source"], "allocated");
        assert_eq!(v["available"][0]["source"], "free");
        assert_eq!(v["used_by_inbounds"][0]["tag"], "ss");
    }

    #[test]
    fn ip_mode_links_share_one_entry_port() {
        let geo = geo::GeoInfo::default();
        for (proto, tr) in [("vless","ws"),("vless","xhttp"),("vless","httpupgrade"),
                            ("vless","grpc"),("vmess","ws"),("trojan","ws"),
                            ("shadowsocks","ws")] {
            let mut v = ib(proto, tr, "none");
            v.port = 11001; v.host = "203.0.113.10".into(); v.sni = String::new();
            v.path = if tr == "grpc" { "/api-abc123".into() } else { "/api/v1/abc123".into() };
            let mut extra = json!({});
            normalize_ip_extra(&mut extra, proto, tr, "203.0.113.10", 443);
            v.extra = extra;
            assert!(is_ip_inbound(&v) && is_front_inbound(&v));
            assert!(!is_domain_inbound(&v));
            // Env front port must never override the IP entry port.
            assert_eq!(public_port_with(&v, 25235), 443);
            let cred = if proto == "vless" || proto == "vmess" {
                uuid::Uuid::new_v4().to_string() } else { "pw123".into() };
            let link = inbound_link(&v, &cred, &json!({}), "example.com", &geo).unwrap();
            if proto != "vmess" { assert!(link.contains("203.0.113.10:443"), "{link}"); }
            assert!(!link.contains("sni=") && !link.contains("security=tls"), "{link}");
            // IP entry (security=none): auto would pick stream-up
            // and mismatch the packet-up sidecar behind nginx.
            if tr == "xhttp" { assert!(link.contains("mode=packet-up"), "{link}"); }
            // Routes generated for the plain entry listener.
            assert!(nginx_routes_conf(&[v.clone()]).contains(&v.path));
        }
        // Port Manager view: shared entry + conflicts + protected.
        let mut a = ib("vless", "ws", "none"); a.port = 11001;
        a.extra = json!({"mode":"ip","public_host":"203.0.113.10","public_port":443});
        let v = classify_ports(&BTreeSet::new(), &BTreeSet::new(), &[a], |_| false);
        assert_eq!(v["port_manager"]["entry_ports"][0], 443);
        assert_eq!(v["port_manager"]["protected"][0]["port"], 22);
        assert_eq!(v["port_manager"]["shared_entry_inbounds"][0]["mode"], "ip");
    }
    #[test]
    fn hundred_user_link_generation_simulation() {
        // Mock 100 users x 4 entry inbounds: pure link generation,
        // no core/proxy run. Must stay fast on a weak VPS.
        let geo = geo::GeoInfo::default();
        let mut inbounds = vec![];
        for (i, tr) in ["ws","xhttp","httpupgrade","grpc"].iter().enumerate() {
            let mut v = ib("vless", tr, "none");
            v.id = i as i64; v.port = 11001 + i as i64;
            v.host = "203.0.113.10".into(); v.sni = String::new();
            v.path = format!("/api/v1/u{i}");
            v.extra = json!({"mode":"ip","public_host":"203.0.113.10","public_port":443});
            inbounds.push(v);
        }
        let t0 = std::time::Instant::now();
        let mut n = 0;
        for _ in 0..100 {
            let cred = uuid::Uuid::new_v4().to_string();
            for v in &inbounds {
                inbound_link(v, &cred, &json!({}), "example.com", &geo).unwrap();
                n += 1;
            }
        }
        assert_eq!(n, 400);
        assert!(t0.elapsed().as_secs() < 5, "too slow: {:?}", t0.elapsed());
    }

    #[test]
    fn dallas_link_inbound_core_consistency() {
        // Dallas allocation shape: front domain
        // panel.go.altare.global on allocated 27629
        // (nginx path routes + MTProto SNI split), Hysteria2 UDP
        // 27623, direct SS TCP + WireGuard UDP sharing 27635,
        // AmneziaWG UDP 27636. Stored rows carry STALE host/sni/
        // public_host from the previous server; link, nginx
        // route and core config must still agree on the current
        // front host/port/path/mode.
        let front = "panel.go.altare.global";
        let front_port = 27629;
        let geo = geo::GeoInfo::default();
        let cred = "11111111-2222-3333-4444-555555555555";
        let users = vec![protocols::ServerUser {
            username: "a".into(), credential: cred.into(),
            extra: json!({"method": protocols::SS_METHOD,
                "public_key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
                "address": "10.66.0.8/32"})}];
        let mut all = vec![];
        for (i, (proto, tr)) in [
            ("vless", "ws"), ("vless", "httpupgrade"),
            ("vless", "grpc"), ("vless", "xhttp"),
            ("vmess", "ws"), ("trojan", "ws"),
            ("shadowsocks", "ws"),
        ].iter().enumerate() {
            let mut v = ib(proto, tr, "tls");
            v.id = i as i64 + 1;
            v.tag = format!("{proto}-{tr}");
            v.port = 11001 + i as i64;
            v.host = "stale-old.example.com".into();
            v.sni = "stale-old.example.com".into();
            v.path = if *tr == "grpc" {
                format!("/api-d{i}")
            } else { format!("/api/v1/d{i}") };
            v.extra = json!({"mode": "domain",
                "public_port": 25235,
                "public_host": "stale-old.example.com",
                "tls_mode": "proxy",
                "bridge": *proto == "shadowsocks"});
            let c = if *proto == "vless" || *proto == "vmess" {
                cred } else { "pw123" };
            let link = inbound_link_with(&v, c, &json!({}),
                front, &geo, front, front_port).unwrap();
            assert!(!link.contains("stale-old"), "{proto}/{tr}: {link}");
            if *proto != "vmess" {
                assert!(!link.contains(":1100"), "{proto}/{tr}: {link}");
            }
            if *proto == "vmess" {
                let cfg: Value = serde_json::from_slice(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        link.trim_start_matches("vmess://")).unwrap())
                    .unwrap();
                assert_eq!(cfg["add"], front);
                assert_eq!(cfg["port"], "27629");
                assert_eq!(cfg["sni"], front);
                assert_eq!(cfg["host"], front);
                assert_eq!(cfg["path"], v.path);
            } else {
                assert!(link.contains(&format!("@{front}:27629")),
                    "{proto}/{tr}: {link}");
            }
            if *tr == "xhttp" {
                assert!(link.contains("mode=packet-up"), "{link}");
                let x = xray_inbound_with(&v, &users, front,
                    front_port).unwrap();
                assert_eq!(x["listen"], "127.0.0.1");
                assert_eq!(x["port"], v.port);
                assert_eq!(x["streamSettings"]["security"], "none");
                assert_eq!(x["streamSettings"]["xhttpSettings"]["mode"],
                           "packet-up");
                assert_eq!(x["streamSettings"]["xhttpSettings"]["host"],
                           "");
                assert_eq!(x["streamSettings"]["xhttpSettings"]["path"],
                           v.path);
            } else if *proto == "shadowsocks" {
                // Bridge plugin host = front (link + server opts).
                assert_eq!(ss_ws_plugin_host(&v, "", front), front);
                assert!(link.contains(&format!(
                    "host%3D{front}")), "{link}");
            } else {
                let cfg = singbox_inbound(&v, &users).unwrap();
                assert_eq!(cfg["listen"], "127.0.0.1", "{proto}/{tr}");
                assert_eq!(cfg["listen_port"], v.port);
                assert!(cfg.get("tls").is_none(),
                    "nginx terminates TLS: {cfg}");
                assert_eq!(cfg["transport"]["type"], *tr);
                if *tr == "grpc" {
                    assert_eq!(cfg["transport"]["service_name"],
                               v.path.trim_start_matches('/'));
                    assert!(link.contains(&format!(
                        "serviceName={}", v.path.trim_start_matches('/'))),
                        "{link}");
                } else {
                    assert_eq!(cfg["transport"]["path"], v.path);
                    if *proto != "vmess" {
                        assert!(link.contains(&format!(
                            "path={}", v.path.replace('/', "%2F"))),
                            "{link}");
                    }
                }
                if *tr == "httpupgrade" {
                    // No stale host validation behind nginx.
                    assert!(cfg["transport"].get("host").is_none(),
                        "{cfg}");
                }
            }
            all.push(v);
        }
        // nginx routes: every front path -> its internal port.
        let conf = nginx_routes_conf(&all);
        for v in &all {
            assert!(conf.contains(&v.path), "{} missing: {conf}", v.path);
            assert!(conf.contains(&format!("127.0.0.1:{}", v.port)),
                "{} upstream missing: {conf}", v.tag);
        }
        assert!(conf.contains("location /api/v1/d3 {"), "xhttp prefix");
        assert!(conf.contains("location /api-d2 {"), "grpc prefix");
        assert!(conf.contains("location = /api-d2 {"), "grpc shim");
        // Direct SS TCP 27635 + WG UDP 27635 share the number;
        // AWG 27636, Hysteria2 27623 are distinct UDP ports.
        let mut ss = ib("shadowsocks", "tcp", "none");
        ss.port = 27635; ss.host = "203.0.113.10".into();
        ss.sni = String::new(); ss.path = String::new();
        ss.extra = json!({});
        let link = inbound_link_with(&ss, "pw123", &json!({}),
            front, &geo, front, front_port).unwrap();
        assert!(link.contains("@203.0.113.10:27635"), "{link}");
        let cfg = singbox_inbound(&ss, &users).unwrap();
        assert_eq!(cfg["listen_port"], 27635);
        assert_eq!(cfg["network"], "tcp");
        assert_eq!(cfg["method"], protocols::SS_METHOD);
        assert!(protocols::hysteria2_udp_collision(
            27623, true, 27635, true, 27636).is_none());
        // Direct-host resolution: go.altare never dialled for UDP
        // when the host IP is known; MTProto on the front port
        // keeps the front domain (SNI split), off-front dials IP.
        assert_eq!(protocols::direct_endpoint_host(
            front, front, front, "203.0.113.10"), "203.0.113.10");
        assert_eq!(protocols::direct_endpoint_host(
            "", front, front, "203.0.113.10"), "203.0.113.10");
        assert_eq!(protocols::mtproto_endpoint_host(
            "", front, front, "203.0.113.10", 27629, front_port),
            front);
        assert_eq!(protocols::mtproto_endpoint_host(
            "", front, front, "203.0.113.10", 27636, front_port),
            "203.0.113.10");
    }
    #[test]
    fn entry_domain_is_front_fallback_when_env_empty() {
        // Panel entry_domain wins over installer env; IPs/junk never
        // become a front domain.
        assert_eq!(front_domain_from("env.example.org", "entry.example.org"),
                   "entry.example.org");
        assert_eq!(front_domain_from("", "entry.example.org"),
                   "entry.example.org");
        assert_eq!(front_domain_from("  ", "https://entry.example.org/"),
                   "entry.example.org");
        assert_eq!(front_domain_from("", "203.0.113.10"), "");
        assert_eq!(front_domain_from("", "not a host"), "");
        assert_eq!(front_domain_from("", ""), "");
        // Link + nginx metadata + bridge host all resolve to the
        // entry-domain front for a stale-host domain inbound.
        let front = front_domain_from("", "entry.example.org");
        let mut v = ib("vless", "ws", "tls");
        v.port = 11001; v.path = "/api/v1/abc123".into();
        v.host = "old.example.org".into(); v.sni = "old.example.org".into();
        v.extra = json!({"mode": "domain", "public_port": 443,
            "public_host": "old.example.org", "tls_mode": "proxy"});
        let cred = uuid::Uuid::new_v4().to_string();
        let link = inbound_link_with(&v, &cred, &json!({}),
            "panel.example.org", &geo::GeoInfo::default(),
            &front, 443).unwrap();
        assert!(link.contains("@entry.example.org:443"), "{link}");
        assert!(link.contains("sni=entry.example.org"), "{link}");
        assert!(link.contains("host=entry.example.org"), "{link}");
        assert!(!link.contains("old.example.org"), "{link}");
        assert_eq!(effective_public_host(&v, "", &front),
                   "entry.example.org");
        assert_eq!(ss_ws_plugin_host(&v, "", &front),
                   "entry.example.org");
        let conf = nginx_routes_conf(&[v]);
        assert!(conf.contains("location = /api/v1/abc123"), "{conf}");
        assert!(conf.contains("127.0.0.1:11001"), "{conf}");
    }

    #[test]
    fn legacy_sync_target_never_resurrects_disabled_duplicate() {
        let mut legacy = ib("vless", "tcp", "tls");
        legacy.id = 1; legacy.tag = "vless-in".into();
        legacy.port = 443; legacy.path = String::new();
        legacy.extra = json!({});
        let mut domain = ib("vless", "ws", "tls");
        domain.id = 9; domain.tag = "vless-ws".into();
        domain.port = 11001; domain.path = "/api/v1/abc123".into();
        domain.extra = json!({"mode": "domain", "public_port": 443,
            "public_host": "entry.example.org", "tls_mode": "proxy"});
        // Disabled seeded duplicate + enabled domain inbound:
        // protocol PUT sync must not touch the duplicate.
        legacy.enabled = false;
        let all = vec![legacy.clone(), domain.clone()];
        assert!(legacy_sync_target(&all, "vless").is_none());
        // Disabled legacy alone: toggle still re-enables it.
        let all = vec![legacy.clone()];
        assert_eq!(legacy_sync_target(&all, "vless").map(|i| i.id),
                   Some(1));
        // Enabled legacy + domain: legacy sync still applies.
        legacy.enabled = true;
        let all = vec![legacy, domain];
        assert_eq!(legacy_sync_target(&all, "vless").map(|i| i.id),
                   Some(1));
        // Disabled seeded + enabled direct sibling: sync the
        // enabled direct row, never the disabled duplicate.
        let mut direct = ib("vless", "tcp", "tls");
        direct.id = 5; direct.tag = "vless-direct".into();
        direct.port = 10443; direct.path = String::new();
        direct.extra = json!({}); direct.enabled = true;
        let mut seeded = all[0].clone(); seeded.enabled = false;
        let all2 = vec![seeded, direct];
        assert_eq!(legacy_sync_target(&all2, "vless").map(|i| i.id),
                   Some(5));
        // No non-front row at all: nothing to sync.
        let all = vec![all[1].clone()];
        assert!(legacy_sync_target(&all, "vless").is_none());
    }
}
