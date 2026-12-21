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
/// some ISPs while the panel domain:443 (VLESS/VMess/Trojan WS) works.
/// Ensure an additional SS-over-WebSocket+TLS inbound exists so every
/// subscription carries BOTH "Shadowsocks" (direct) and
/// "Shadowsocks WS" (domain:443, path /vireon-ss, v2ray-plugin).
/// The WS side MUST be terminated by the real v2ray-plugin in
/// server mode (scripts/ss_ws_server.sh; nginx /vireon-ss ->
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
pub fn ss_ws_fallback(existing: &[Inbound], domain: &str) -> Option<Inbound> {
    if domain.is_empty() || domain.parse::<std::net::IpAddr>().is_ok() { return None; }
    let has_direct = existing.iter().any(|i| i.enabled
        && i.protocol == "shadowsocks" && i.transport == "tcp");
    let has_ws = existing.iter().any(|i|
        i.protocol == "shadowsocks" && i.transport == "ws");
    if !has_direct || has_ws { return None; }
    Some(Inbound { id: 0, tag: "shadowsocks-ws".into(), name: "WS".into(),
        protocol: "shadowsocks".into(), transport: "ws".into(),
        security: "tls".into(), port: 11005, path: "/vireon-ss".into(),
        host: domain.into(), sni: domain.into(), enabled: true,
        extra: json!({"public_port": 443, "public_host": domain,
            "tls_mode": "proxy", "bridge": true,
            "bridge_kind": "v2ray-plugin"}) })
}

async fn ensure_ss_ws_fallback(pool: &SqlitePool) {
    let existing = list_inbounds(pool).await;
    // Domain = host/sni of an existing WS inbound (panel domain),
    // else the global host setting when it is a hostname.
    let mut domain = existing.iter()
        .find(|i| i.transport == "ws" && !i.host.is_empty()
            && i.host.parse::<std::net::IpAddr>().is_err())
        .map(|i| i.host.clone()).unwrap_or_default();
    if domain.is_empty() {
        domain = settings::get_all(pool).await
            .get("host").cloned().unwrap_or_default();
    }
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
    if count > 0 { ensure_ss_ws_fallback(pool).await; return; }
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

fn validate(b: &InboundBody, cur: Option<&Inbound>) -> ApiResult<(String,String,String,String,i64,String,String,String,bool,Value)> {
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
    let host = pick(&b.host, cur.map(|c| c.host.as_str()).unwrap_or(""));
    let sni = pick(&b.sni, cur.map(|c| c.sni.as_str()).unwrap_or(""));
    for v in [&host, &sni] {
        if !v.is_empty() && !settings::valid_host(v) { return Err(ApiError::bad("invalid host/sni")); }
    }
    let enabled = b.enabled.or(cur.map(|c| c.enabled)).unwrap_or(true);
    let mut extra = cur.map(|c| c.extra.clone()).unwrap_or(json!({}));
    if let Some(e) = &b.extra {
        if let (Some(dst), Some(src)) = (extra.as_object_mut(), e.as_object()) {
            for (k, v) in src {
                if k == "reality_private_key" && v.as_str() == Some("***") { continue; }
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
    if security == "reality" {
        let pk = extra.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("");
        if pk.is_empty() {
            return Err(ApiError::bad("reality needs extra.reality_public_key (and reality_private_key for xray)"));
        }
    }
    Ok((protocol, transport, security, path, port, host, sni,
        pick(&b.name, cur.map(|c| c.name.as_str()).unwrap_or("")), enabled, extra))
}

#[derive(Deserialize, Default)]
pub struct InboundBody {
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
    Ok(Json(json!({"items": items,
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
    json!({
        "available": available,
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

pub async fn create(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>, Json(body): Json<InboundBody>) -> ApiResult<Json<Value>>
{
    let (protocol, transport, security, path, port, host, sni, name, enabled, extra) =
        validate(&body, None)?;
    let tag = body.tag.clone().filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| format!("{protocol}-{transport}-{port}"));
    if tag.len() > 64 || tag.contains(char::is_whitespace) {
        return Err(ApiError::bad("invalid tag"));
    }
    let pool = state.pool().await;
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
    Ok(Json(ib.to_json()))
}

async fn fetch(pool: &SqlitePool, id: i64) -> ApiResult<Inbound> {
    list_inbounds(pool).await.into_iter().find(|i| i.id == id)
        .ok_or_else(|| ApiError::not_found("inbound not found"))
}

pub async fn update(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
    Json(body): Json<InboundBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let cur = fetch(&pool, id).await?;
    let (protocol, transport, security, path, port, host, sni, name, enabled, extra) =
        validate(&body, Some(&cur))?;
    check_port_conflict(&pool, port, enabled, Some(id)).await?;
    let tag = body.tag.clone().filter(|t| !t.trim().is_empty()).unwrap_or(cur.tag.clone());
    let extra = encrypt_extra_secrets(&extra)?;
    sqlx::query("UPDATE inbounds SET tag=?,name=?,protocol=?,transport=?,security=?,port=?,path=?,host=?,sni=?,enabled=?,extra_json=?,updated_at=? WHERE id=?")
        .bind(&tag).bind(&name).bind(&protocol).bind(&transport).bind(&security)
        .bind(port).bind(&path).bind(&host).bind(&sni)
        .bind(if enabled { 1 } else { 0 }).bind(extra.to_string())
        .bind(crate::now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "inbound.update", &tag, "").await;
    Ok(Json(fetch(&pool, id).await?.to_json()))
}

pub async fn delete(State(state): State<crate::AppState>,
    Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let cur = fetch(&pool, id).await?;
    sqlx::query("DELETE FROM inbounds WHERE id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "inbound.delete", &cur.tag, "").await;
    Ok(Json(json!({"ok": true})))
}

/// Client link for one user on one inbound.
pub fn inbound_link(ib: &Inbound, credential: &str, extra: &Value,
    global_host: &str, geo: &geo::GeoInfo) -> Result<String, String>
{
    // Client-facing endpoint may differ from the core listen socket:
    // behind a reverse proxy (Altare domain :443 -> nginx -> local WS
    // inbound :11001) the link must carry the public port, not the
    // listen port, or every config except direct-UDP WireGuard gets
    // no ping. extra.public_port / extra.public_host override.
    let public_host = ib.extra_str("public_host");
    let host = if !public_host.is_empty() { public_host }
        else if ib.host.is_empty() { global_host } else { &ib.host };
    let public_port = ib.extra.get("public_port").and_then(|v| v.as_i64())
        .filter(|p| (1..=65535).contains(p)).unwrap_or(ib.port);
    let base = geo::config_name(geo, &ib.protocol);
    let name = if ib.name.is_empty() || ib.name == ib.protocol { base }
        else { format!("{base} {}", ib.name) };
    let ctx = protocols::LinkCtx { host, port: public_port, name: &name,
        wg_server_public: "", transport: &ib.transport, security: &ib.security,
        path: &ib.path, sni: &ib.sni, insecure: false, pinned_ca256: "",
        mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
        obfs_password: "", wg_ws: false,
        reality_public_key: ib.extra_str("reality_public_key"),
        reality_short_id: ib.extra_str("reality_short_id") };
    protocols::client_link(&ib.protocol, credential, extra, &ctx)
}

async fn users_for(pool: &SqlitePool, protocol: &str, inbound_id: i64)
    -> ApiResult<Vec<protocols::ServerUser>>
{
    // Per-user inbound selection: no user_inbounds rows = all
    // inbounds; rows = only those inbounds carry this user.
    let rows = sqlx::query(
        "SELECT u.username AS username, up.credential AS credential, up.extra_json AS extra_json \
         FROM user_protocols up JOIN users u ON u.id=up.user_id \
         WHERE up.protocol=? AND up.enabled=1 AND u.enabled=1 \
           AND (NOT EXISTS (SELECT 1 FROM user_inbounds ui WHERE ui.user_id=u.id) \
                OR EXISTS (SELECT 1 FROM user_inbounds ui \
                           WHERE ui.user_id=u.id AND ui.inbound_id=?)) \
         ORDER BY u.id")
        .bind(protocol).bind(inbound_id).fetch_all(pool).await?;
    // Decrypt only for core config generation; failure is a clear
    // error, never ciphertext credentials in the config.
    let mut users = Vec::new();
    for r in &rows {
        let credential = secrets::decrypt_secret(&r.get::<String, _>("credential"))
            .map_err(|e| ApiError::internal(format!("credential for {protocol}: {e}")))?;
        users.push(protocols::ServerUser {
            username: r.get("username"), credential,
            extra: serde_json::from_str(&r.get::<String, _>("extra_json")).unwrap_or(json!({})),
        });
    }
    Ok(users)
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

fn xray_inbound(ib: &Inbound, users: &[protocols::ServerUser]) -> Result<Value, String> {
    let clients: Vec<Value> = users.iter().map(|u| match ib.protocol.as_str() {
        "vless" => json!({"id": u.credential, "email": u.username}),
        "vmess" => json!({"id": u.credential, "alterId": 0, "email": u.username}),
        "trojan" => json!({"password": u.credential, "email": u.username}),
        _ => json!({"password": u.credential, "email": u.username,
            "method": protocols::SS_METHOD}),
    }).collect();
    let mut stream = json!({"network": ib.transport, "security": ib.security});
    match ib.transport.as_str() {
        "ws" => stream["wsSettings"] = json!({"path": if ib.path.is_empty() { "/" } else { &ib.path },
            "headers": {"Host": ib.host}}),
        "grpc" => stream["grpcSettings"] = json!({"serviceName": ib.path.trim_start_matches('/')}),
        "httpupgrade" => stream["httpupgradeSettings"] = json!({
            "path": if ib.path.is_empty() { "/" } else { &ib.path }, "host": ib.host}),
        "xhttp" => stream["xhttpSettings"] = json!({
            "path": if ib.path.is_empty() { "/" } else { &ib.path }, "host": ib.host,
            "mode": ib.extra_str("xhttp_mode")}),
        _ => {}
    }
    if ib.security == "tls" {
        stream["tlsSettings"] = json!({"serverName": ib.sni,
            "certificates": [{"certificateFile": "/etc/vireon/cert.pem",
                "keyFile": "/etc/vireon/key.pem"}]});
    } else if ib.security == "reality" {
        stream["realitySettings"] = json!({"show": false,
            "dest": format!("{}:443", ib.sni), "xver": 0,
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
    Ok(json!({"tag": ib.tag, "listen": "0.0.0.0", "port": ib.port,
        "protocol": ib.protocol, "settings": settings, "streamSettings": stream}))
}

#[derive(Deserialize, Default)]
pub struct ConfigQuery { pub engine: Option<String> }

/// GET /api/inbounds/config?engine=singbox|xray — full core config for
/// all enabled inbounds. Reality private keys are included (admin-only
/// endpoint; this config is what the core runs).
pub async fn core_config(State(state): State<crate::AppState>,
    Query(q): Query<ConfigQuery>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let engine = q.engine.as_deref().unwrap_or("singbox");
    if !["singbox", "xray"].contains(&engine) {
        return Err(ApiError::bad("engine must be singbox or xray"));
    }
    let mut inbounds = vec![];
    let mut bridges = vec![];
    let mut stat_users: Vec<String> = vec![];
    let mut stat_inbounds: Vec<String> = vec![];
    let all_inbounds = list_inbounds(&pool).await;
    // Direct SS inbound the SS-WS bridge forwards to.
    let direct_ss_port = all_inbounds.iter()
        .find(|i| i.enabled && i.protocol == "shadowsocks" && i.transport == "tcp")
        .map(|i| i.port);
    for ib in all_inbounds.iter().filter(|i| i.enabled) {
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
                    "server;mode=websocket;host={};path={}", ib.host, ib.path),
                "public_host": ib.host, "public_port": 443}));
            continue;
        }
        let users = users_for(&pool, &ib.protocol, ib.id).await?;
        for u in &users {
            if !stat_users.contains(&u.username) { stat_users.push(u.username.clone()); }
        }
        stat_inbounds.push(ib.tag.clone());
        if engine == "xray" {
            inbounds.push(xray_inbound(ib, &users).map_err(ApiError::internal)?);
        }
        else { inbounds.push(singbox_inbound(ib, &users).map_err(ApiError::bad)?); }
    }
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
        let clash_secret = secrets::decrypt_secret(
            map.get("clash_secret").map(|s| s.as_str()).unwrap_or(""))
            .unwrap_or_default();
        let mut clash = json!({"external_controller": "127.0.0.1:9090"});
        if !clash_secret.is_empty() { clash["secret"] = json!(clash_secret); }
        json!({"log": {"level": "info"}, "inbounds": inbounds,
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
    Ok(Json(json!({"engine": engine, "config": cfg, "bridges": bridges})))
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
            "v2ray-plugin;mode=websocket;host=cdn.example.com;path=%2Fvireon-ss;tls");
        protocols::validate_link("shadowsocks", &link).unwrap();
        let cred = uuid::Uuid::new_v4().to_string();
        let link = inbound_link(&ib("vless", "tcp", "reality"), &cred, &json!({}),
            "example.com", &geo).unwrap();
        assert!(link.contains("security=reality") && link.contains("pbk=PUBKEY")
            && link.contains("sid=ab12"), "{link}");
        // private key masked in API json
        assert_eq!(ib("vless", "tcp", "reality").to_json()["extra"]["reality_private_key"], "***");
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
        assert!(validate(&bad, None).is_err());
        let bad = InboundBody { extra: Some(json!({"tls_mode": "banana"})),
            ..Default::default() };
        assert!(validate(&bad, None).is_err());
    }
    #[test]
    fn ss_ws_iran_fallback() {
        // Direct SS only -> fallback WS inbound on domain:443.
        let mut direct = ib("shadowsocks", "tcp", "none");
        direct.port = 25404; direct.host = "195.0.2.1".into();
        let fb = ss_ws_fallback(&[direct.clone()], "panel.example.com").unwrap();
        assert_eq!(fb.tag, "shadowsocks-ws");
        assert_eq!(fb.path, "/vireon-ss");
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
    fn validation_combos() {
        let ok = InboundBody { protocol: Some("shadowsocks".into()),
            transport: Some("ws".into()), security: Some("tls".into()),
            port: Some(25235), path: Some("/vireon-ss".into()),
            host: Some("cz.example.com".into()), ..Default::default() };
        let v = validate(&ok, None).unwrap();
        assert_eq!(v.4, 25235);
        let bad = InboundBody { protocol: Some("shadowsocks".into()),
            transport: Some("grpc".into()), ..Default::default() };
        assert!(validate(&bad, None).is_err());
        let bad = InboundBody { protocol: Some("shadowsocks".into()),
            transport: Some("tcp".into()), security: Some("tls".into()),
            ..Default::default() };
        assert!(validate(&bad, None).is_err());
        let bad = InboundBody { protocol: Some("hysteria2".into()), ..Default::default() };
        assert!(validate(&bad, None).is_err());
        let bad = InboundBody { security: Some("reality".into()), ..Default::default() };
        assert!(validate(&bad, None).is_err());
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
}
