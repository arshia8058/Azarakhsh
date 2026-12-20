//! Stage 3 — core telemetry ingestion (mock-first, honest).
//!
//! A core agent (sing-box/xray sidecar, see docs/TELEMETRY.md) POSTs
//! connection snapshots with deltas. The panel never invents app/device/
//! country: those fields stay null unless the agent supplies them.
//! Disconnect is a *request*: it takes effect only when the agent acts
//! on the disconnect list returned by ingest and acks it.
use crate::{audit, auth::AdminCtx, dashboard::date_string, now, random_hex,
            settings, sha256_hex, users, ApiError, ApiResult, AppState};
use axum::{extract::{Path, Query, State}, http::HeaderMap, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::{HashMap, HashSet};

pub const ONLINE_WINDOW_SECS: i64 = 120;
const TOKEN_HASH_KEY: &str = "telemetry_ingest_token_hash";
const LAST_INGEST_KEY: &str = "telemetry_last_ingest_at";
const MAX_DELTA: i64 = 10 * 1024 * 1024 * 1024 * 1024; // 10 TiB per report

/// Constant-time equality for equal-length inputs (hash comparison).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}

async fn verify_ingest_token(pool: &SqlitePool, headers: &HeaderMap) -> ApiResult<()> {
    let stored = settings::get(pool, TOKEN_HASH_KEY).await;
    let provided = headers.get("x-vireon-ingest-token")
        .and_then(|v| v.to_str().ok()).unwrap_or("");
    if stored.is_empty() || provided.is_empty()
        || !ct_eq(sha256_hex(provided.as_bytes()).as_bytes(), stored.as_bytes()) {
        return Err(ApiError::unauthorized());
    }
    Ok(())
}

/// POST /api/telemetry/token/rotate — owner/admin. Token shown once;
/// only its SHA-256 hash is stored.
pub async fn rotate_token(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_full() { return Err(ApiError::forbidden("owner/admin only")); }
    let pool = state.pool().await;
    let token = random_hex(32);
    settings::set(&pool, TOKEN_HASH_KEY, &sha256_hex(token.as_bytes())).await?;
    audit::log(&pool, Some(ctx.admin_id), "telemetry.token_rotate", "", "").await;
    Ok(Json(json!({"token": token, "shown_once": true,
        "note": "store this token in the core agent now; it is not shown again"})))
}

/// GET /api/telemetry/status — owner/admin, never returns the token/hash.
pub async fn status(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_full() { return Err(ApiError::forbidden("owner/admin only")); }
    let pool = state.pool().await;
    let configured = !settings::get(&pool, TOKEN_HASH_KEY).await.is_empty();
    let last: Option<i64> = settings::get(&pool, LAST_INGEST_KEY).await.parse().ok();
    Ok(Json(json!({"token_configured": configured, "last_ingest_at": last,
                   "online_window_seconds": ONLINE_WINDOW_SECS})))
}

#[derive(Deserialize, Default)]
pub struct IngestConn {
    pub external_id: String,
    pub username: String,
    #[serde(default)] pub ip: String,
    #[serde(default)] pub protocol: String,
    #[serde(default)] pub app: Option<String>,
    #[serde(default)] pub device: Option<String>,
    #[serde(default)] pub started_at: Option<i64>,
    #[serde(default)] pub last_seen_at: Option<i64>,
    #[serde(default)] pub upload_delta: i64,
    #[serde(default)] pub download_delta: i64,
    #[serde(default)] pub ended: bool,
}

#[derive(Deserialize, Default)]
pub struct IngestBody {
    #[serde(default, alias = "events")]
    pub connections: Vec<IngestConn>,
}

fn clean_opt(v: &Option<String>) -> Option<String> {
    v.as_ref().map(|s| s.trim().chars().take(128).collect::<String>())
        .filter(|s| !s.is_empty())
}

/// Pure validation of one reported connection.
pub fn validate_conn(c: &IngestConn) -> Result<(), &'static str> {
    if c.external_id.trim().is_empty() || c.external_id.len() > 128 {
        return Err("invalid external_id");
    }
    if c.username.trim().is_empty() || c.username.len() > 64 {
        return Err("invalid username");
    }
    if !c.ip.trim().is_empty() && c.ip.trim().parse::<std::net::IpAddr>().is_err() {
        return Err("invalid ip");
    }
    if c.protocol.len() > 32 { return Err("invalid protocol"); }
    if !(0..=MAX_DELTA).contains(&c.upload_delta)
        || !(0..=MAX_DELTA).contains(&c.download_delta) {
        return Err("invalid delta");
    }
    Ok(())
}

/// Disconnect reason for a user row, or None when the user may stay
/// connected. Mirrors users::user_status precedence.
pub fn block_reason(enabled: bool, start_at: Option<i64>, expires_at: Option<i64>,
                    volume_limit: i64, used: i64, at: i64) -> Option<&'static str> {
    if !enabled { return Some("disabled"); }
    if matches!(start_at, Some(s) if s > at) { return Some("not_started"); }
    if matches!(expires_at, Some(e) if e > 0 && e <= at) { return Some("expired"); }
    if volume_limit > 0 && used >= volume_limit { return Some("volume_exceeded"); }
    None
}

/// Device key for the device limit: explicit device id when the agent
/// supplies one, else the source IP (documented approximation).
pub fn device_key(device: Option<&str>, ip: &str) -> String {
    match device.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => format!("dev:{d}"),
        None => format!("ip:{ip}"),
    }
}

/// Compute the disconnect list over all not-ended connections.
/// Device limit: newest devices (by latest started_at) beyond the
/// limit are excess; all their connections are listed.
pub async fn disconnect_list(pool: &SqlitePool, at: i64) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT c.id AS cid, c.external_id AS external_id, c.username AS username, \
                c.ip AS ip, c.device AS device, c.started_at AS started_at, \
                c.disconnect_requested_at AS disconnect_requested_at, \
                u.id AS uid, u.enabled AS enabled, u.start_at AS start_at, \
                u.expires_at AS expires_at, u.volume_limit_bytes AS volume_limit_bytes, \
                u.upload_bytes AS upload_bytes, u.download_bytes AS download_bytes, \
                u.device_limit AS device_limit \
         FROM connections c JOIN users u ON u.id=c.user_id \
         WHERE c.ended_at IS NULL ORDER BY c.started_at ASC, c.id ASC")
        .fetch_all(pool).await?;
    // Device-limit excess per user.
    let mut excess: HashSet<i64> = HashSet::new();
    let mut by_user: HashMap<i64, (i64, Vec<&sqlx::sqlite::SqliteRow>)> = HashMap::new();
    for r in &rows {
        let limit: i64 = r.get("device_limit");
        if limit > 0 {
            by_user.entry(r.get::<i64, _>("uid")).or_insert((limit, vec![])).1.push(r);
        }
    }
    for (_uid, (limit, conns)) in &by_user {
        // Latest started_at per device key.
        let mut newest: HashMap<String, i64> = HashMap::new();
        for r in conns {
            let key = device_key(r.get::<Option<String>, _>("device").as_deref(),
                                 &r.get::<String, _>("ip"));
            let started: i64 = r.get("started_at");
            newest.entry(key).and_modify(|v| *v = (*v).max(started)).or_insert(started);
        }
        if (newest.len() as i64) > *limit {
            let mut devices: Vec<(String, i64)> = newest.into_iter().collect();
            devices.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let excess_keys: HashSet<String> = devices
                .into_iter().skip(*limit as usize).map(|(k, _)| k).collect();
            for r in conns {
                let key = device_key(r.get::<Option<String>, _>("device").as_deref(),
                                     &r.get::<String, _>("ip"));
                if excess_keys.contains(&key) { excess.insert(r.get::<i64, _>("cid")); }
            }
        }
    }
    let mut out = vec![];
    for r in &rows {
        let cid: i64 = r.get("cid");
        let reason = if r.get::<Option<i64>, _>("disconnect_requested_at").is_some() {
            Some("admin_requested")
        } else if let Some(reason) = block_reason(
            r.get::<i64, _>("enabled") != 0,
            r.get("start_at"), r.get("expires_at"),
            r.get("volume_limit_bytes"),
            r.get::<i64, _>("upload_bytes") + r.get::<i64, _>("download_bytes"), at) {
            Some(reason)
        } else if excess.contains(&cid) {
            Some("device_limit")
        } else { None };
        if let Some(reason) = reason {
            out.push(json!({"connection_id": cid,
                            "external_id": r.get::<String, _>("external_id"),
                            "username": r.get::<String, _>("username"),
                            "reason": reason}));
        }
    }
    Ok(out)
}

/// POST /api/telemetry/ingest — core-agent snapshot with byte deltas.
/// Deltas are applied exactly once per report: the agent must send
/// bytes since its previous report for that connection, never totals.
pub async fn ingest(State(state): State<AppState>, headers: HeaderMap,
                    Json(body): Json<IngestBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    verify_ingest_token(&pool, &headers).await?;
    if body.connections.len() > 5000 {
        return Err(ApiError::bad("too many connections in one report"));
    }
    let at = now();
    let (mut accepted, mut rejected) = (0i64, 0i64);
    let mut rejected_usernames: Vec<String> = vec![];
    let mut tx = pool.begin().await?;
    for c in &body.connections {
        if validate_conn(c).is_err() { rejected += 1; continue; }
        let username = c.username.trim();
        let user = sqlx::query(
            "SELECT id,last_seen_at FROM users WHERE username=?")
            .bind(username).fetch_optional(&mut *tx).await?;
        let Some(user) = user else {
            rejected += 1;
            if !rejected_usernames.iter().any(|u| u == username) {
                rejected_usernames.push(username.to_string());
            }
            continue; // unknown username: never create a user from telemetry
        };
        let user_id: i64 = user.get("id");
        let last_seen = c.last_seen_at.filter(|t| *t > 0).unwrap_or(at).min(at + 300);
        let started = c.started_at.filter(|t| *t > 0).unwrap_or(last_seen).min(last_seen);
        let ip = c.ip.trim();
        let protocol = c.protocol.trim().to_ascii_lowercase();
        let existing = sqlx::query(
            "SELECT id,user_id,last_seen_at,ended_at,disconnect_requested_at \
             FROM connections WHERE external_id=?")
            .bind(c.external_id.trim()).fetch_optional(&mut *tx).await?;
        let conn_id: i64;
        match &existing {
            Some(row) if row.get::<Option<i64>, _>("user_id") != Some(user_id) => {
                rejected += 1; continue; // external_id belongs to another user
            }
            Some(row) => {
                conn_id = row.get("id");
                let seen = last_seen.max(row.get::<i64, _>("last_seen_at"));
                if c.ended {
                    sqlx::query(
                        "UPDATE connections SET ip=CASE WHEN ?='' THEN ip ELSE ? END, \
                         protocol=CASE WHEN ?='' THEN protocol ELSE ? END, \
                         app=COALESCE(?,app), device=COALESCE(?,device), \
                         last_seen_at=?, ended_at=?, status='ended', \
                         upload_bytes=upload_bytes+?, download_bytes=download_bytes+? \
                         WHERE id=?")
                        .bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                        .bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                        .bind(seen).bind(seen)
                        .bind(c.upload_delta).bind(c.download_delta).bind(conn_id)
                        .execute(&mut *tx).await?;
                    if row.get::<Option<i64>, _>("disconnect_requested_at").is_some()
                        && row.get::<Option<i64>, _>("ended_at").is_none() {
                        sqlx::query(
                            "INSERT INTO telemetry_events(connection_id,external_id,kind,detail,created_at) \
                             VALUES(?,?,'disconnect_acked','ended via ingest',?)")
                            .bind(conn_id).bind(c.external_id.trim()).bind(at)
                            .execute(&mut *tx).await?;
                    }
                } else {
                    // A live report for an ended connection reopens it
                    // (agent restarted reusing the id) and clears any
                    // stale disconnect request.
                    sqlx::query(
                        "UPDATE connections SET ip=CASE WHEN ?='' THEN ip ELSE ? END, \
                         protocol=CASE WHEN ?='' THEN protocol ELSE ? END, \
                         app=COALESCE(?,app), device=COALESCE(?,device), \
                         last_seen_at=?, ended_at=NULL, \
                         status=CASE WHEN disconnect_requested_at IS NOT NULL \
                                     THEN 'disconnect_requested' ELSE 'active' END, \
                         upload_bytes=upload_bytes+?, download_bytes=download_bytes+? \
                         WHERE id=?")
                        .bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                        .bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                        .bind(seen)
                        .bind(c.upload_delta).bind(c.download_delta).bind(conn_id)
                        .execute(&mut *tx).await?;
                }
            }
            None => {
                conn_id = sqlx::query(
                    "INSERT INTO connections(external_id,user_id,username,ip,protocol,app,device,\
                     started_at,last_seen_at,ended_at,upload_bytes,download_bytes,status) \
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
                    .bind(c.external_id.trim()).bind(user_id).bind(username)
                    .bind(ip).bind(&protocol).bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                    .bind(started).bind(last_seen)
                    .bind(if c.ended { Some(last_seen) } else { None })
                    .bind(c.upload_delta).bind(c.download_delta)
                    .bind(if c.ended { "ended" } else { "active" })
                    .execute(&mut *tx).await?.last_insert_rowid();
                // Meaningful event only: first time we see this connection.
                sqlx::query(
                    "INSERT INTO user_events(user_id,username,actor_admin_id,actor_username,action,detail,created_at) \
                     VALUES(?,?,NULL,'','connection_first_seen',?,?)")
                    .bind(user_id).bind(username)
                    .bind(format!("{protocol} {ip}").trim().to_string()).bind(at)
                    .execute(&mut *tx).await?;
            }
        }
        let _ = conn_id;
        // Usage accounting: user totals + traffic_daily (day of last_seen, UTC).
        if c.upload_delta > 0 || c.download_delta > 0 {
            sqlx::query(
                "UPDATE users SET upload_bytes=upload_bytes+?, download_bytes=download_bytes+? WHERE id=?")
                .bind(c.upload_delta).bind(c.download_delta).bind(user_id)
                .execute(&mut *tx).await?;
            sqlx::query(
                "INSERT INTO traffic_daily(user_id,day,upload_bytes,download_bytes) VALUES(?,?,?,?) \
                 ON CONFLICT(user_id,day) DO UPDATE SET \
                 upload_bytes=upload_bytes+excluded.upload_bytes, \
                 download_bytes=download_bytes+excluded.download_bytes")
                .bind(user_id).bind(date_string(last_seen))
                .bind(c.upload_delta).bind(c.download_delta)
                .execute(&mut *tx).await?;
        }
        // Last-connection snapshot, only from the freshest report.
        let prev_seen: Option<i64> = user.get("last_seen_at");
        if prev_seen.is_none_or(|p| last_seen >= p) {
            sqlx::query(
                "UPDATE users SET last_seen_at=?, \
                 last_ip=CASE WHEN ?='' THEN last_ip ELSE ? END, \
                 last_protocol=CASE WHEN ?='' THEN last_protocol ELSE ? END \
                 WHERE id=?")
                .bind(last_seen).bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                .bind(user_id).execute(&mut *tx).await?;
        }
        accepted += 1;
    }
    tx.commit().await?;
    settings::set(&pool, LAST_INGEST_KEY, &at.to_string()).await?;
    Ok(Json(json!({
        "ok": true, "accepted": accepted, "rejected": rejected,
        "rejected_usernames": rejected_usernames,
        "disconnect": disconnect_list(&pool, at).await?,
        "server_time": at,
    })))
}

#[derive(Deserialize, Default)]
pub struct AckBody {
    #[serde(default)] pub external_ids: Vec<String>,
    #[serde(default)] pub acks: Vec<AckItem>,
}
#[derive(Deserialize)]
pub struct AckItem { pub external_id: String }

/// POST /api/telemetry/ack — agent confirms disconnects took effect.
pub async fn ack(State(state): State<AppState>, headers: HeaderMap,
                 Json(body): Json<AckBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    verify_ingest_token(&pool, &headers).await?;
    let mut ids: Vec<String> = body.external_ids;
    ids.extend(body.acks.into_iter().map(|a| a.external_id));
    if ids.len() > 5000 { return Err(ApiError::bad("too many acks")); }
    let at = now();
    let (mut acked, mut unknown) = (0i64, 0i64);
    for external_id in &ids {
        let row = sqlx::query(
            "SELECT id,user_id,username,ended_at,disconnect_requested_at \
             FROM connections WHERE external_id=?")
            .bind(external_id.trim()).fetch_optional(&pool).await?;
        let Some(row) = row else { unknown += 1; continue };
        let conn_id: i64 = row.get("id");
        if row.get::<Option<i64>, _>("ended_at").is_none() {
            sqlx::query(
                "UPDATE connections SET ended_at=?, last_seen_at=MAX(last_seen_at,?), \
                 status='ended' WHERE id=?")
                .bind(at).bind(at).bind(conn_id).execute(&pool).await?;
            sqlx::query(
                "INSERT INTO telemetry_events(connection_id,external_id,kind,detail,created_at) \
                 VALUES(?,?,'disconnect_acked','',?)")
                .bind(conn_id).bind(external_id.trim()).bind(at).execute(&pool).await?;
            if row.get::<Option<i64>, _>("disconnect_requested_at").is_some() {
                users::log_event(&pool, row.get("user_id"),
                    &row.get::<String, _>("username"), None,
                    "disconnect_acked", external_id.trim()).await;
            }
        }
        acked += 1;
    }
    Ok(Json(json!({"ok": true, "acked": acked, "unknown": unknown, "server_time": at})))
}

pub fn conn_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": r.get::<i64, _>("id"),
        "external_id": r.get::<String, _>("external_id"),
        "user_id": r.get::<Option<i64>, _>("user_id"),
        "username": r.get::<String, _>("username"),
        "ip": r.get::<String, _>("ip"),
        "protocol": r.get::<String, _>("protocol"),
        "app": r.get::<Option<String>, _>("app"),
        "device": r.get::<Option<String>, _>("device"),
        "started_at": r.get::<i64, _>("started_at"),
        "last_seen_at": r.get::<i64, _>("last_seen_at"),
        "ended_at": r.get::<Option<i64>, _>("ended_at"),
        "upload_bytes": r.get::<i64, _>("upload_bytes"),
        "download_bytes": r.get::<i64, _>("download_bytes"),
        "disconnect_requested_at": r.get::<Option<i64>, _>("disconnect_requested_at"),
        "status": r.get::<String, _>("status"),
        "online": r.get::<Option<i64>, _>("ended_at").is_none()
            && now() - r.get::<i64, _>("last_seen_at") <= ONLINE_WINDOW_SECS,
    })
}

#[derive(Deserialize, Default)]
pub struct ConnQ {
    pub status: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// GET /api/connections — owner/admin all, operator own users only,
/// viewer denied (IPs are sensitive).
pub async fn list_connections(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                              Query(q): Query<ConnQ>) -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access connections")); }
    let pool = state.pool().await;
    let mut where_sql = String::from(" WHERE 1=1");
    let mut binds: Vec<String> = vec![];
    let mut scope: Vec<i64> = vec![];
    if ctx.is_operator() {
        where_sql.push_str(" AND u.owner_admin_id=?");
        scope.push(ctx.admin_id);
    }
    match q.status.as_deref() {
        None | Some("") | Some("all") => {}
        Some("active") => where_sql.push_str(" AND c.ended_at IS NULL"),
        Some("ended") => where_sql.push_str(" AND c.ended_at IS NOT NULL"),
        Some("disconnect_requested") =>
            where_sql.push_str(" AND c.status='disconnect_requested' AND c.ended_at IS NULL"),
        Some(other) => return Err(ApiError::bad(format!("unknown status filter: {other}"))),
    }
    if let Some(s) = &q.search {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND (c.username LIKE ? OR c.ip LIKE ? OR c.protocol LIKE ?)");
            let pat = format!("%{}%", s.trim());
            binds.extend([pat.clone(), pat.clone(), pat]);
        }
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let offset = q.offset.unwrap_or(0).max(0);
    let count_sql = format!(
        "SELECT COUNT(*) FROM connections c LEFT JOIN users u ON u.id=c.user_id{where_sql}");
    let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &scope { cq = cq.bind(b); }
    for b in &binds { cq = cq.bind(b); }
    let total: i64 = cq.fetch_one(&pool).await?;
    let sql = format!(
        "SELECT c.* FROM connections c LEFT JOIN users u ON u.id=c.user_id{where_sql} \
         ORDER BY c.last_seen_at DESC, c.id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&sql);
    for b in &scope { query = query.bind(b); }
    for b in &binds { query = query.bind(b); }
    let rows = query.bind(limit).bind(offset).fetch_all(&pool).await?;
    Ok(Json(json!({"items": rows.iter().map(conn_json).collect::<Vec<_>>(),
                   "total": total, "online_window_seconds": ONLINE_WINDOW_SECS})))
}

/// GET /api/users/{id}/connections — history, scoped like the user.
pub async fn user_connections(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                              Path(id): Path<i64>, Query(q): Query<ConnQ>)
    -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access connections")); }
    let pool = state.pool().await;
    users::fetch_user_scoped(&pool, &ctx, id).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let rows = sqlx::query(
        "SELECT * FROM connections WHERE user_id=? ORDER BY last_seen_at DESC, id DESC LIMIT ?")
        .bind(id).bind(limit).fetch_all(&pool).await?;
    Ok(Json(json!({"items": rows.iter().map(conn_json).collect::<Vec<_>>(),
                   "total": rows.len()})))
}

/// POST /api/connections/{id}/disconnect — request a disconnect.
/// Honest semantics: the core agent receives it on its next ingest and
/// must ack; this is not an instant kill by the panel itself.
pub async fn request_disconnect(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                                Path(id): Path<i64>) -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot disconnect")); }
    let pool = state.pool().await;
    let row = sqlx::query(
        "SELECT c.*, u.owner_admin_id AS owner_admin_id FROM connections c \
         LEFT JOIN users u ON u.id=c.user_id WHERE c.id=?")
        .bind(id).fetch_optional(&pool).await?
        .ok_or_else(|| ApiError::not_found("connection not found"))?;
    if ctx.is_operator() && row.get::<Option<i64>, _>("owner_admin_id") != Some(ctx.admin_id) {
        return Err(ApiError::not_found("connection not found"));
    }
    if row.get::<Option<i64>, _>("ended_at").is_some() {
        return Ok(Json(json!({"ok": true, "already_ended": true,
            "connection": conn_json(&row),
            "message": "connection already ended"})));
    }
    let at = now();
    if row.get::<Option<i64>, _>("disconnect_requested_at").is_none() {
        sqlx::query(
            "UPDATE connections SET disconnect_requested_at=?, status='disconnect_requested' WHERE id=?")
            .bind(at).bind(id).execute(&pool).await?;
        users::log_event(&pool, row.get("user_id"), &row.get::<String, _>("username"),
            Some(&ctx), "disconnect_requested",
            &row.get::<String, _>("external_id")).await;
        audit::log(&pool, Some(ctx.admin_id), "connection.disconnect_request",
            &row.get::<String, _>("username"),
            &row.get::<String, _>("external_id")).await;
    }
    let fresh = sqlx::query("SELECT * FROM connections WHERE id=?").bind(id)
        .fetch_one(&pool).await?;
    Ok(Json(json!({"ok": true, "already_ended": false,
        "connection": conn_json(&fresh),
        "message": "disconnect requested; the core agent applies it on its next telemetry report and acks — not an instant kill"})))
}

/// Annotate user JSON objects with online/active-connection/device
/// counts derived from fresh (<=120s) not-ended connections.
pub async fn annotate_users(pool: &SqlitePool, items: &mut [Value]) {
    let at = now();
    for item in items.iter_mut() {
        let last_seen = item["last_seen_at"].as_i64();
        item["online"] = json!(last_seen.is_some_and(|t| at - t <= ONLINE_WINDOW_SECS));
        item["active_connections"] = json!(0);
        item["distinct_devices"] = json!(0);
    }
    if items.is_empty() { return; }
    let ids: Vec<i64> = items.iter().filter_map(|u| u["id"].as_i64()).collect();
    if ids.is_empty() { return; }
    let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT user_id, ip, device FROM connections \
         WHERE ended_at IS NULL AND last_seen_at>=? AND user_id IN ({placeholders})");
    let mut q = sqlx::query(&sql).bind(at - ONLINE_WINDOW_SECS);
    for id in &ids { q = q.bind(id); }
    let rows = q.fetch_all(pool).await.unwrap_or_default();
    let mut counts: HashMap<i64, (i64, HashSet<String>)> = HashMap::new();
    for r in &rows {
        let entry = counts.entry(r.get::<i64, _>("user_id")).or_default();
        entry.0 += 1;
        entry.1.insert(device_key(r.get::<Option<String>, _>("device").as_deref(),
                                  &r.get::<String, _>("ip")));
    }
    for item in items.iter_mut() {
        if let Some((count, devices)) = item["id"].as_i64().and_then(|id| counts.get(&id)) {
            item["active_connections"] = json!(count);
            item["distinct_devices"] = json!(devices.len());
            if *count > 0 { item["online"] = json!(true); }
        }
    }
}

/// Scoped online-user / active-connection counts for the dashboard.
pub async fn online_counts(pool: &SqlitePool, ctx: &AdminCtx) -> (i64, i64) {
    let since = now() - ONLINE_WINDOW_SECS;
    let (users_sql, conns_sql) = if ctx.is_operator() {
        ("SELECT COUNT(DISTINCT c.user_id) FROM connections c JOIN users u ON u.id=c.user_id \
          WHERE c.ended_at IS NULL AND c.last_seen_at>=? AND u.owner_admin_id=?",
         "SELECT COUNT(*) FROM connections c JOIN users u ON u.id=c.user_id \
          WHERE c.ended_at IS NULL AND c.last_seen_at>=? AND u.owner_admin_id=?")
    } else {
        ("SELECT COUNT(DISTINCT user_id) FROM connections \
          WHERE ended_at IS NULL AND last_seen_at>=?",
         "SELECT COUNT(*) FROM connections WHERE ended_at IS NULL AND last_seen_at>=?")
    };
    let mut q1 = sqlx::query_scalar::<_, i64>(users_sql).bind(since);
    let mut q2 = sqlx::query_scalar::<_, i64>(conns_sql).bind(since);
    if ctx.is_operator() { q1 = q1.bind(ctx.admin_id); q2 = q2.bind(ctx.admin_id); }
    (q1.fetch_one(pool).await.unwrap_or(0), q2.fetch_one(pool).await.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ct_eq_and_validation() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        let ok = IngestConn { external_id: "c1".into(), username: "alice".into(),
            ip: "203.0.113.7".into(), protocol: "vless".into(), ..Default::default() };
        assert!(validate_conn(&ok).is_ok());
        let bad_ip = IngestConn { ip: "not-an-ip".into(), ..IngestConn {
            external_id: "c1".into(), username: "alice".into(), ..Default::default() } };
        assert!(validate_conn(&bad_ip).is_err());
        let bad_delta = IngestConn { upload_delta: -1, ..IngestConn {
            external_id: "c1".into(), username: "alice".into(), ..Default::default() } };
        assert!(validate_conn(&bad_delta).is_err());
    }
    #[test]
    fn block_reason_precedence() {
        assert_eq!(block_reason(false, Some(2000), Some(500), 10, 10, 1000), Some("disabled"));
        assert_eq!(block_reason(true, Some(2000), Some(500), 10, 10, 1000), Some("not_started"));
        assert_eq!(block_reason(true, None, Some(500), 10, 10, 1000), Some("expired"));
        assert_eq!(block_reason(true, None, Some(5000), 10, 10, 1000), Some("volume_exceeded"));
        assert_eq!(block_reason(true, None, Some(5000), 10, 1, 1000), None);
        assert_eq!(block_reason(true, None, None, 0, 999, 1000), None);
    }
    #[test]
    fn device_key_prefers_device() {
        assert_eq!(device_key(Some("phone-1"), "1.2.3.4"), "dev:phone-1");
        assert_eq!(device_key(Some("  "), "1.2.3.4"), "ip:1.2.3.4");
        assert_eq!(device_key(None, "1.2.3.4"), "ip:1.2.3.4");
    }
}
