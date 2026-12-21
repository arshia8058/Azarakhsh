use crate::{audit, auth::AdminCtx, inbounds, now, operators, protocols, secrets, subscriptions, telegram, telemetry, ApiError, ApiResult, AppState};
use axum::{extract::{Path, Query, State}, http::header, response::{IntoResponse, Response}, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// Status precedence: disabled > not_started > expired >
/// volume_exceeded > active. Pure (time injected) for tests.
pub fn user_status_at(u: &Value, at: i64) -> &'static str {
    if !u["enabled"].as_bool().unwrap_or(false) { return "disabled"; }
    if let Some(start) = u["start_at"].as_i64() {
        if start > at { return "not_started"; }
    }
    let exp = u["expires_at"].as_i64();
    if let Some(e) = exp { if e > 0 && e <= at { return "expired"; } }
    let limit = u["volume_limit_bytes"].as_i64().unwrap_or(0);
    let used = u["upload_bytes"].as_i64().unwrap_or(0) + u["download_bytes"].as_i64().unwrap_or(0);
    if limit > 0 && used >= limit { return "volume_exceeded"; }
    "active"
}
pub fn user_status(u: &Value) -> &'static str { user_status_at(u, now()) }

/// Maintenance decision (pure): an enabled, already-started user who is
/// expired or over volume gets disabled, with the reason.
pub fn maintenance_reason(enabled: bool, start_at: Option<i64>, expires_at: Option<i64>,
                          volume_limit: i64, used: i64, at: i64) -> Option<&'static str> {
    if !enabled { return None; }
    if matches!(start_at, Some(s) if s > at) { return None; }
    if matches!(expires_at, Some(e) if e > 0 && e <= at) { return Some("expired"); }
    if volume_limit > 0 && used >= volume_limit { return Some("volume_exceeded"); }
    None
}

pub fn row_to_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    let username: String = r.get("username");
    let mut v = json!({
        "id": r.get::<i64,_>("id"), "username": username, "name": username,
        "note": r.get::<String,_>("note"), "enabled": r.get::<i64,_>("enabled") != 0,
        "expires_at": r.get::<Option<i64>,_>("expires_at"),
        "volume_limit_bytes": r.get::<i64,_>("volume_limit_bytes"),
        "volume_bytes": r.get::<i64,_>("volume_limit_bytes"),
        "upload_bytes": r.get::<i64,_>("upload_bytes"),
        "download_bytes": r.get::<i64,_>("download_bytes"),
        "created_at": r.get::<i64,_>("created_at"), "updated_at": r.get::<i64,_>("updated_at"),
        "owner_admin_id": r.get::<Option<i64>,_>("owner_admin_id"),
        "start_at": r.get::<Option<i64>,_>("start_at"),
        "device_limit": r.get::<i64,_>("device_limit"),
        "speed_limit_up_kbps": r.get::<i64,_>("speed_limit_up_kbps"),
        "speed_limit_down_kbps": r.get::<i64,_>("speed_limit_down_kbps"),
        "speed_limit_up_mbps": r.get::<i64,_>("speed_limit_up_kbps") as f64 / 1000.0,
        "speed_limit_down_mbps": r.get::<i64,_>("speed_limit_down_kbps") as f64 / 1000.0,
        // Refined by telemetry::annotate_users from the agent's last
        // enforcement report; "unknown" until the agent reports.
        "speed_enforcement": "unknown",
        "expiry_message": r.get::<String,_>("expiry_message"),
        "last_seen_at": r.get::<Option<i64>,_>("last_seen_at"),
        "last_ip": r.get::<Option<String>,_>("last_ip"),
        "last_protocol": r.get::<Option<String>,_>("last_protocol"),
    });
    // Online is set by annotate_users from fresh not-ended
    // connections only; last_seen alone must not pin a user online.
    v["online"] = json!(false);
    v["active_connections"] = json!(0);
    v["distinct_devices"] = json!(0);
    let used = v["upload_bytes"].as_i64().unwrap() + v["download_bytes"].as_i64().unwrap();
    v["used_bytes"] = json!(used);
    v["status"] = json!(user_status(&v));
    v
}

pub async fn fetch_user(pool: &SqlitePool, id: i64) -> ApiResult<Value> {
    let row = sqlx::query("SELECT * FROM users WHERE id=?").bind(id)
        .fetch_optional(pool).await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    Ok(row_to_json(&row))
}

/// Ownership scoping: operators only ever see their own users; another
/// operator's user is indistinguishable from a missing one (404).
pub async fn fetch_user_scoped(pool: &SqlitePool, ctx: &AdminCtx, id: i64) -> ApiResult<Value> {
    let user = fetch_user(pool, id).await?;
    if ctx.is_operator() && user["owner_admin_id"].as_i64() != Some(ctx.admin_id) {
        return Err(ApiError::not_found("user not found"));
    }
    Ok(user)
}

/// Per-user change log (Stage 2). Username/actor are snapshots.
pub async fn log_event(pool: &SqlitePool, user_id: Option<i64>, username: &str,
                       ctx: Option<&AdminCtx>, action: &str, detail: &str) {
    let _ = sqlx::query(
        "INSERT INTO user_events(user_id,username,actor_admin_id,actor_username,action,detail,created_at)          VALUES(?,?,?,?,?,?,?)")
        .bind(user_id).bind(username)
        .bind(ctx.map(|c| c.admin_id)).bind(ctx.map(|c| c.username.as_str()).unwrap_or(""))
        .bind(action).bind(detail).bind(now())
        .execute(pool).await;
}

pub async fn user_events(pool: &SqlitePool, user_id: i64, limit: i64) -> Vec<Value> {
    let rows = sqlx::query(
        "SELECT id,user_id,username,actor_admin_id,actor_username,action,detail,created_at          FROM user_events WHERE user_id=? ORDER BY id DESC LIMIT ?")
        .bind(user_id).bind(limit).fetch_all(pool).await.unwrap_or_default();
    rows.iter().map(|r| {
        let detail: String = r.get("detail");
        json!({"id": r.get::<i64, _>("id"), "user_id": r.get::<Option<i64>, _>("user_id"),
               "username": r.get::<String, _>("username"),
               "actor_admin_id": r.get::<Option<i64>, _>("actor_admin_id"),
               "actor": r.get::<String, _>("actor_username"),
               "action": r.get::<String, _>("action"), "type": r.get::<String, _>("action"),
               "detail": detail.clone(), "message": detail,
               "created_at": r.get::<i64, _>("created_at")})
    }).collect()
}

/// Days since epoch for a civil date (inverse of dashboard::ymd_from_epoch_days).
pub fn epoch_days_from_ymd(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse an ISO-8601 date/datetime ("2030-01-02", "2030-01-02T23:59:59Z",
/// with optional fractional seconds and ±HH:MM offset) to epoch seconds.
pub fn parse_iso8601(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<i64>() { return Some(n); }
    let (date, rest) = match s.split_once(['T', ' ']) {
        Some((d, r)) => (d, Some(r)),
        None => (s, None),
    };
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) { return None; }
    let mut secs = epoch_days_from_ymd(y, m, d) * 86_400;
    if let Some(rest) = rest {
        let (time, offset_secs) = if let Some(t) = rest.strip_suffix('Z') {
            (t, 0i64)
        } else if let Some(idx) = rest.rfind(['+', '-']) {
            if idx == 0 { return None; }
            let (t, off) = rest.split_at(idx);
            let sign = if rest.as_bytes()[idx] == b'-' { -1 } else { 1 };
            let mut op = off[1..].split(':');
            let oh: i64 = op.next()?.parse().ok()?;
            let om: i64 = op.next().unwrap_or("0").parse().ok()?;
            (t, sign * (oh * 3600 + om * 60))
        } else {
            (rest, 0)
        };
        let time = time.split('.').next()?;
        let mut tp = time.split(':');
        let hh: i64 = tp.next()?.parse().ok()?;
        let mm: i64 = tp.next().unwrap_or("0").parse().ok()?;
        let ss: i64 = tp.next().unwrap_or("0").parse().ok()?;
        if hh > 23 || mm > 59 || ss > 60 { return None; }
        secs += hh * 3600 + mm * 60 + ss - offset_secs;
    }
    Some(secs)
}

/// expires_at as sent by clients: epoch seconds (number) or ISO-8601 string.
#[derive(Debug, Clone, Copy)]
pub struct FlexTime(pub i64);
impl<'de> Deserialize<'de> for FlexTime {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: serde::Deserializer<'de> {
        let v = Value::deserialize(deserializer)?;
        match &v {
            Value::Number(n) => n.as_i64().map(FlexTime)
                .ok_or_else(|| serde::de::Error::custom("expires_at must be epoch seconds")),
            Value::String(s) => parse_iso8601(s).map(FlexTime)
                .ok_or_else(|| serde::de::Error::custom("expires_at must be epoch seconds or ISO-8601")),
            _ => Err(serde::de::Error::custom("expires_at must be epoch seconds or ISO-8601")),
        }
    }
}

/// Distinguish "field absent" (None) from "field present as null"
/// (Some(None) = clear) for expires_at on update.
pub fn de_present_flextime<'de, D>(deserializer: D) -> Result<Option<Option<FlexTime>>, D::Error>
where D: serde::Deserializer<'de> {
    Option::<FlexTime>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct ListQ {
    pub search: Option<String>, pub enabled: Option<bool>, pub status: Option<String>,
    pub limit: Option<i64>, pub offset: Option<i64>,
    pub page: Option<i64>, pub per_page: Option<i64>,
}

pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                  Query(q): Query<ListQ>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let mut where_sql = String::from(" WHERE 1=1");
    // Operator isolation: only own users, ever.
    let mut scope_binds: Vec<i64> = vec![];
    if ctx.is_operator() {
        where_sql.push_str(" AND owner_admin_id=?");
        scope_binds.push(ctx.admin_id);
    }
    let mut search_binds: Vec<String> = vec![];
    if let Some(s) = &q.search {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND (username LIKE ? OR note LIKE ?)");
            let pat = format!("%{}%", s.trim());
            search_binds.push(pat.clone()); search_binds.push(pat);
        }
    }
    if let Some(en) = q.enabled {
        where_sql.push_str(if en { " AND enabled=1" } else { " AND enabled=0" });
    }
    // Status filter in SQL (mirrors user_status precedence) so pagination
    // and total stay correct.
    let t = now();
    let mut status_binds: Vec<i64> = vec![];
    match q.status.as_deref() {
        None | Some("") | Some("all") => {}
        Some("disabled") => where_sql.push_str(" AND enabled=0"),
        Some("not_started") => {
            where_sql.push_str(" AND enabled=1 AND start_at IS NOT NULL AND start_at>?");
            status_binds.push(t);
        }
        Some("expired") => {
            where_sql.push_str(" AND enabled=1 AND (start_at IS NULL OR start_at<=?) \
                                 AND expires_at IS NOT NULL AND expires_at>0 AND expires_at<=?");
            status_binds.push(t); status_binds.push(t);
        }
        Some("volume_exceeded") => {
            where_sql.push_str(" AND enabled=1 AND (start_at IS NULL OR start_at<=?) \
                                 AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
                                 AND volume_limit_bytes>0 AND upload_bytes+download_bytes>=volume_limit_bytes");
            status_binds.push(t); status_binds.push(t);
        }
        Some("active") => {
            where_sql.push_str(" AND enabled=1 AND (start_at IS NULL OR start_at<=?) \
                                 AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
                                 AND (volume_limit_bytes=0 OR upload_bytes+download_bytes<volume_limit_bytes)");
            status_binds.push(t); status_binds.push(t);
        }
        Some(other) => return Err(ApiError::bad(format!("unknown status filter: {other}"))),
    }
    let per_page = q.per_page.or(q.limit).unwrap_or(200).clamp(1, 1000);
    let page = q.page.unwrap_or(1).max(1);
    let offset = q.offset.unwrap_or_else(|| (page - 1) * per_page).max(0);

    let count_sql = format!("SELECT COUNT(*) FROM users{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &scope_binds { count_q = count_q.bind(b); }
    for b in &search_binds { count_q = count_q.bind(b); }
    for b in &status_binds { count_q = count_q.bind(b); }
    let total: i64 = count_q.fetch_one(&pool).await?;

    let sql = format!("SELECT * FROM users{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&sql);
    for b in &scope_binds { query = query.bind(b); }
    for b in &search_binds { query = query.bind(b); }
    for b in &status_binds { query = query.bind(b); }
    let rows = query.bind(per_page).bind(offset).fetch_all(&pool).await?;
    let mut items: Vec<Value> = rows.iter().map(row_to_json).collect();

    // Enabled protocol ids per listed user (frontend list column).
    if !items.is_empty() {
        let ids: Vec<i64> = items.iter().filter_map(|u| u["id"].as_i64()).collect();
        let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let proto_sql = format!(
            "SELECT user_id, protocol FROM user_protocols \
             WHERE enabled=1 AND user_id IN ({placeholders})");
        let mut pq = sqlx::query(&proto_sql);
        for id in &ids { pq = pq.bind(id); }
        let prows = pq.fetch_all(&pool).await.unwrap_or_default();
        let mut by_user: HashMap<i64, Vec<String>> = HashMap::new();
        for r in &prows {
            let proto: String = r.get("protocol");
            if protocols::is_protocol(&proto) {
                by_user.entry(r.get::<i64, _>("user_id")).or_default().push(proto);
            }
        }
        for item in &mut items {
            let mut protos = by_user.remove(&item["id"].as_i64().unwrap_or(0)).unwrap_or_default();
            protos.sort_by_key(|p| protocols::PROTOCOLS.iter().position(|x| x == p).unwrap_or(99));
            item["protocols"] = json!(protos);
        }
    }
    for item in &mut items {
        let uid = item["id"].as_i64().unwrap_or(0);
        item["inbound_ids"] = json!(inbounds::user_inbound_ids(&pool, uid).await);
    }
    telemetry::annotate_users(&pool, &mut items).await;
    if ctx.is_viewer() {
        // Viewers see online status, never IPs.
        for item in &mut items { item["last_ip"] = json!(null); }
    }
    Ok(Json(json!({"items": items, "total": total, "page": page, "per_page": per_page})))
}

#[derive(Deserialize)]
pub struct CreateUser {
    pub username: Option<String>,
    /// Frontend alias for username.
    pub name: Option<String>,
    pub note: Option<String>,
    pub days: Option<i64>,
    /// Frontend alias for days; expires_at (when non-null) wins over both.
    pub duration_days: Option<i64>,
    pub expires_at: Option<FlexTime>,
    pub volume_gb: Option<f64>,
    pub volume_limit_bytes: Option<i64>,
    /// Frontend alias for volume_limit_bytes.
    pub volume_bytes: Option<i64>,
    pub enabled: Option<bool>,
    /// Enable only these protocols; absent = all, empty = none.
    pub protocols: Option<Vec<String>>,
    pub start_at: Option<FlexTime>,
    pub device_limit: Option<i64>,
    pub expiry_message: Option<String>,
    pub speed_limit_up_kbps: Option<i64>,
    pub speed_limit_down_kbps: Option<i64>,
    pub speed_limit_up_mbps: Option<f64>,
    pub speed_limit_down_mbps: Option<f64>,
    /// Owner/admin may create a user owned by another account
    /// (e.g. an operator); operators always own their users.
    pub owner_admin_id: Option<i64>,
    /// Inbounds this user gets; absent/null/empty = all enabled.
    pub inbound_ids: Option<Vec<i64>>,
}

pub fn validate_lifecycle(device_limit: Option<i64>, expiry_message: Option<&str>) -> ApiResult<()> {
    if device_limit.is_some_and(|d| !(0..=10_000).contains(&d)) {
        return Err(ApiError::bad("invalid device_limit"));
    }
    if expiry_message.is_some_and(|m| m.chars().count() > 500) {
        return Err(ApiError::bad("expiry_message too long"));
    }
    Ok(())
}

/// Speed limits: kbps in DB, Mbps accepted from clients. 0 = unlimited.
/// Cap 10 Gbit/s — above any real server link, catches unit mistakes.
pub const MAX_SPEED_KBPS: i64 = 10_000_000;
pub fn mbps_to_kbps(mbps: f64) -> ApiResult<i64> {
    if !mbps.is_finite() || mbps < 0.0 { return Err(ApiError::bad("invalid speed limit")); }
    let kbps = (mbps * 1000.0).round() as i64;
    if kbps > MAX_SPEED_KBPS { return Err(ApiError::bad("speed limit too large")); }
    Ok(kbps)
}
pub fn validate_speed_kbps(kbps: Option<i64>) -> ApiResult<()> {
    if kbps.is_some_and(|k| !(0..=MAX_SPEED_KBPS).contains(&k)) {
        return Err(ApiError::bad("invalid speed limit"));
    }
    Ok(())
}
/// Resolve a speed limit from kbps (wins) or Mbps client fields.
pub fn resolve_speed(kbps: Option<i64>, mbps: Option<f64>) -> ApiResult<Option<i64>> {
    validate_speed_kbps(kbps)?;
    match kbps {
        Some(k) => Ok(Some(k)),
        None => mbps.map(mbps_to_kbps).transpose(),
    }
}

fn gb_to_bytes(gb: f64) -> i64 { (gb * 1024.0 * 1024.0 * 1024.0) as i64 }

fn validate_username(username: &str) -> ApiResult<()> {
    if username.is_empty() || username.len() > 64
        || !username.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err(ApiError::bad("invalid username"));
    }
    Ok(())
}

fn validate_protocol_list(list: &[String]) -> ApiResult<()> {
    for p in list {
        if !protocols::is_protocol(p) {
            return Err(ApiError::bad(format!("unknown protocol: {p}")));
        }
    }
    Ok(())
}

pub async fn create(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Json(body): Json<CreateUser>,
) -> ApiResult<Json<Value>> {
    let username = body.username.as_deref().or(body.name.as_deref())
        .unwrap_or("").trim().to_string();
    validate_username(&username)?;
    if let Some(list) = &body.protocols { validate_protocol_list(list)?; }
    let duration = body.duration_days.or(body.days);
    if let Some(d) = duration {
        if !(0..=36_500).contains(&d) { return Err(ApiError::bad("invalid duration_days")); }
    }
    // Precedence when both are sent: explicit expires_at, then duration.
    let expires_at = body.expires_at.map(|f| f.0)
        .or_else(|| duration.map(|d| body.start_at.map(|f| f.0).unwrap_or_else(now) + d * 86400));
    let volume = body.volume_limit_bytes.or(body.volume_bytes)
        .or_else(|| body.volume_gb.map(gb_to_bytes)).unwrap_or(0).max(0);
    validate_lifecycle(body.device_limit, body.expiry_message.as_deref())?;
    let speed_up = resolve_speed(body.speed_limit_up_kbps, body.speed_limit_up_mbps)?.unwrap_or(0);
    let speed_down = resolve_speed(body.speed_limit_down_kbps, body.speed_limit_down_mbps)?.unwrap_or(0);
    operators::enforce_credit(&ctx)?;
    let pool = state.pool().await;
    // Ownership: operators own their users; owner/admin may assign.
    let owner_admin_id = match body.owner_admin_id {
        Some(oid) if oid != ctx.admin_id => {
            if !ctx.is_full() {
                return Err(ApiError::forbidden("operators can only create their own users"));
            }
            let role: Option<String> = sqlx::query_scalar("SELECT role FROM admins WHERE id=?")
                .bind(oid).fetch_optional(&pool).await?;
            match role.as_deref() {
                None => return Err(ApiError::bad("owner_admin_id does not exist")),
                Some("viewer") => return Err(ApiError::bad("a viewer cannot own users")),
                _ => oid,
            }
        }
        _ => ctx.admin_id,
    };
    operators::enforce_create_quota(&pool, owner_admin_id, volume).await?;
    if let Some(ids) = &body.inbound_ids {
        inbounds::validate_inbound_ids(&pool, ids).await?;
    }
    let id = sqlx::query(
        "INSERT INTO users(username,note,enabled,expires_at,volume_limit_bytes,created_at,updated_at,\
                           owner_admin_id,start_at,device_limit,expiry_message,\
                           speed_limit_up_kbps,speed_limit_down_kbps) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(&username).bind(body.note.clone().unwrap_or_default())
        .bind(if body.enabled.unwrap_or(true) { 1 } else { 0 })
        .bind(expires_at).bind(volume).bind(now()).bind(now())
        .bind(owner_admin_id).bind(body.start_at.map(|f| f.0))
        .bind(body.device_limit.unwrap_or(0))
        .bind(body.expiry_message.clone().unwrap_or_default())
        .bind(speed_up).bind(speed_down)
        .execute(&pool).await?.last_insert_rowid();
    for (proto, cred, extra) in protocols::generate_credentials(id) {
        let enabled = body.protocols.as_ref()
            .map(|list| list.iter().any(|p| p == &proto)).unwrap_or(true);
        // Encrypted at rest when a server key is configured.
        let cred = secrets::encrypt_secret(&cred).map_err(ApiError::internal)?;
        sqlx::query("INSERT INTO user_protocols(user_id,protocol,credential,extra_json,enabled) VALUES(?,?,?,?,?)")
            .bind(id).bind(proto).bind(cred).bind(extra.to_string())
            .bind(enabled as i64)
            .execute(&pool).await?;
    }
    inbounds::set_user_inbounds(&pool, id, body.inbound_ids.as_deref()).await?;
    // Issue initial subscription token (shown once, stored hashed)
    let token = subscriptions::issue_token(&pool, id).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.create", &username, "").await;
    log_event(&pool, Some(id), &username, Some(&ctx), "create",
        &format!("speed up {speed_up} kbps down {speed_down} kbps")).await;
    telegram::notify_event(&state, "user_created", format!("👤 کاربر جدید ساخته شد: {username}")).await;
    let mut user = fetch_user(&pool, id).await?;
    user["protocols"] = json!(enabled_protocols(&pool, id).await);
    user["inbound_ids"] = json!(inbounds::user_inbound_ids(&pool, id).await);
    user["subscription_token"] = json!(token);
    user["subscription_url"] = json!(format!("/sub/{token}"));
    Ok(Json(user))
}

async fn enabled_protocols(pool: &SqlitePool, user_id: i64) -> Vec<String> {
    let rows = sqlx::query("SELECT protocol FROM user_protocols WHERE user_id=? AND enabled=1")
        .bind(user_id).fetch_all(pool).await.unwrap_or_default();
    let mut protos: Vec<String> = rows.iter().map(|r| r.get::<String, _>("protocol"))
        .filter(|p| protocols::is_protocol(p)).collect();
    protos.sort_by_key(|p| protocols::PROTOCOLS.iter().position(|x| x == p).unwrap_or(99));
    protos
}

pub async fn detail(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                    Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let mut user = fetch_user_scoped(&pool, &ctx, id).await?;
    let rows = sqlx::query("SELECT protocol,enabled FROM user_protocols WHERE user_id=?")
        .bind(id).fetch_all(&pool).await?;
    let mut proto_rows: Vec<(String, bool)> = rows.iter()
        .map(|r| (r.get::<String, _>("protocol"), r.get::<i64, _>("enabled") != 0))
        .filter(|(p, _)| protocols::is_protocol(p)).collect();
    proto_rows.sort_by_key(|(p, _)| protocols::PROTOCOLS.iter().position(|x| x == p).unwrap_or(99));
    user["protocols"] = json!(proto_rows.iter().map(|(p, en)| json!({
        "id": p, "protocol": p, "enabled": en,
        "status": if *en { "enabled" } else { "disabled" },
    })).collect::<Vec<_>>());
    if ctx.is_viewer() {
        // Viewers never receive credentials or subscription material.
        user["configs"] = json!([]);
        user["subscription"] = json!({"exists": false, "revoked": false});
    } else {
        // Frontend-shaped configs: real links for enabled protocols.
        let links: HashMap<String, String> = subscriptions::build_links(&pool, &user).await?
            .into_iter().collect();
        user["configs"] = json!(proto_rows.iter().map(|(p, en)| {
            let link = links.get(p).cloned().unwrap_or_default();
            let has = links.contains_key(p);
            json!({"id": p, "protocol": p, "config": link, "link": link,
                   "enabled": *en && has,
                   "status": if *en && has { "enabled" } else { "disabled" }})
        }).collect::<Vec<_>>());
        user["subscription"] = subscriptions::status_json(&pool, id).await;
    }
    {
        let mut one = vec![user.clone()];
        telemetry::annotate_users(&pool, &mut one).await;
        user = one.into_iter().next().unwrap();
        if ctx.is_viewer() { user["last_ip"] = json!(null); }
    }
    user["inbound_ids"] = json!(inbounds::user_inbound_ids(&pool, id).await);
    let events = user_events(&pool, id, 50).await;
    user["events"] = json!(events);
    user["activity"] = user["events"].clone();
    Ok(Json(user))
}

pub async fn events(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                    Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    fetch_user_scoped(&pool, &ctx, id).await?;
    Ok(Json(json!({"items": user_events(&pool, id, 100).await})))
}

#[derive(Deserialize, Default)]
pub struct UpdateUser {
    pub username: Option<String>,
    pub name: Option<String>,
    pub note: Option<String>, pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "de_present_flextime")]
    pub expires_at: Option<Option<FlexTime>>,
    pub duration_days: Option<i64>,
    pub volume_limit_bytes: Option<i64>,
    pub volume_bytes: Option<i64>,
    pub volume_gb: Option<f64>,
    pub protocols: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_present_flextime")]
    pub start_at: Option<Option<FlexTime>>,
    pub device_limit: Option<i64>,
    pub expiry_message: Option<String>,
    pub speed_limit_up_kbps: Option<i64>,
    pub speed_limit_down_kbps: Option<i64>,
    pub speed_limit_up_mbps: Option<f64>,
    pub speed_limit_down_mbps: Option<f64>,
    /// Present = replace inbound selection (empty = all enabled).
    pub inbound_ids: Option<Vec<i64>>,
}

pub async fn update(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(id): Path<i64>, Json(body): Json<UpdateUser>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let before = fetch_user_scoped(&pool, &ctx, id).await?;
    // Validate everything before mutating anything.
    if let Some(name) = body.username.as_deref().or(body.name.as_deref()) {
        validate_username(name.trim())?;
    }
    if let Some(list) = &body.protocols { validate_protocol_list(list)?; }
    if let Some(ids) = &body.inbound_ids {
        inbounds::validate_inbound_ids(&pool, ids).await?;
    }
    if let Some(d) = body.duration_days {
        if !(0..=36_500).contains(&d) { return Err(ApiError::bad("invalid duration_days")); }
    }
    validate_lifecycle(body.device_limit, body.expiry_message.as_deref())?;
    let speed_up = resolve_speed(body.speed_limit_up_kbps, body.speed_limit_up_mbps)?;
    let speed_down = resolve_speed(body.speed_limit_down_kbps, body.speed_limit_down_mbps)?;
    let volume = body.volume_limit_bytes.or(body.volume_bytes)
        .or_else(|| body.volume_gb.map(gb_to_bytes));
    // Extending expiry through update is an extend: credit expiry
    // applies (shortening or re-sending the same value does not).
    let before_exp = before["expires_at"].as_i64().filter(|e| *e > 0);
    let extends = match body.expires_at {
        Some(Some(exp)) => before_exp.is_some_and(|b| exp.0 > b),
        Some(None) => before_exp.is_some(),
        None => body.duration_days
            .is_some_and(|d| before_exp.is_some_and(|b| now() + d * 86400 > b)),
    };
    if extends { operators::enforce_credit(&ctx)?; }
    if let Some(v) = volume {
        if let Some(owner_id) = before["owner_admin_id"].as_i64() {
            operators::enforce_volume_quota(&pool, owner_id, Some(id), v.max(0)).await?;
        }
    }
    if let Some(name) = body.username.as_deref().or(body.name.as_deref()) {
        sqlx::query("UPDATE users SET username=? WHERE id=?").bind(name.trim()).bind(id).execute(&pool).await?;
    }
    if let Some(note) = &body.note {
        sqlx::query("UPDATE users SET note=? WHERE id=?").bind(note).bind(id).execute(&pool).await?;
    }
    if let Some(en) = body.enabled {
        sqlx::query("UPDATE users SET enabled=? WHERE id=?").bind(en as i64).bind(id).execute(&pool).await?;
    }
    match body.expires_at {
        Some(Some(exp)) => {
            sqlx::query("UPDATE users SET expires_at=? WHERE id=?").bind(exp.0).bind(id).execute(&pool).await?;
        }
        Some(None) => {
            // Explicit null clears the expiry.
            sqlx::query("UPDATE users SET expires_at=NULL WHERE id=?").bind(id).execute(&pool).await?;
        }
        None => {
            if let Some(d) = body.duration_days {
                sqlx::query("UPDATE users SET expires_at=? WHERE id=?")
                    .bind(now() + d * 86400).bind(id).execute(&pool).await?;
            }
        }
    }
    match body.start_at {
        Some(Some(start)) => {
            sqlx::query("UPDATE users SET start_at=? WHERE id=?").bind(start.0).bind(id).execute(&pool).await?;
        }
        Some(None) => {
            sqlx::query("UPDATE users SET start_at=NULL WHERE id=?").bind(id).execute(&pool).await?;
        }
        None => {}
    }
    if let Some(d) = body.device_limit {
        sqlx::query("UPDATE users SET device_limit=? WHERE id=?").bind(d).bind(id).execute(&pool).await?;
    }
    if let Some(m) = &body.expiry_message {
        sqlx::query("UPDATE users SET expiry_message=? WHERE id=?").bind(m).bind(id).execute(&pool).await?;
    }
    if let Some(v) = volume {
        sqlx::query("UPDATE users SET volume_limit_bytes=? WHERE id=?").bind(v.max(0)).bind(id).execute(&pool).await?;
    }
    if let Some(k) = speed_up {
        sqlx::query("UPDATE users SET speed_limit_up_kbps=? WHERE id=?").bind(k).bind(id).execute(&pool).await?;
    }
    if let Some(k) = speed_down {
        sqlx::query("UPDATE users SET speed_limit_down_kbps=? WHERE id=?").bind(k).bind(id).execute(&pool).await?;
    }
    if let Some(list) = &body.protocols {
        // Backfill credentials for protocols added after this user was
        // created before toggling enabled flags.
        for (proto, cred, extra) in protocols::generate_credentials(id) {
            let cred = secrets::encrypt_secret(&cred).map_err(ApiError::internal)?;
            sqlx::query("INSERT OR IGNORE INTO user_protocols(user_id,protocol,credential,extra_json,enabled) VALUES(?,?,?,?,0)")
                .bind(id).bind(proto).bind(cred).bind(extra.to_string())
                .execute(&pool).await?;
        }
        for proto in protocols::PROTOCOLS {
            let en = list.iter().any(|p| p == proto);
            sqlx::query("UPDATE user_protocols SET enabled=? WHERE user_id=? AND protocol=?")
                .bind(en as i64).bind(id).bind(proto).execute(&pool).await?;
        }
    }
    if body.inbound_ids.is_some() {
        inbounds::set_user_inbounds(&pool, id, body.inbound_ids.as_deref()).await?;
    }
    sqlx::query("UPDATE users SET updated_at=? WHERE id=?").bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.update", &id.to_string(), "").await;
    let mut user = fetch_user(&pool, id).await?;
    let uname = user["username"].as_str().unwrap_or("").to_string();
    log_event(&pool, Some(id), &uname, Some(&ctx), "update", "").await;
    let (old_up, old_down) = (before["speed_limit_up_kbps"].as_i64().unwrap_or(0),
                              before["speed_limit_down_kbps"].as_i64().unwrap_or(0));
    if speed_up.is_some_and(|k| k != old_up) || speed_down.is_some_and(|k| k != old_down) {
        let detail = format!("up {} -> {} kbps, down {} -> {} kbps",
            old_up, speed_up.unwrap_or(old_up), old_down, speed_down.unwrap_or(old_down));
        audit::log(&pool, Some(ctx.admin_id), "user.speed_limit", &uname, &detail).await;
        log_event(&pool, Some(id), &uname, Some(&ctx), "speed_limit", &detail).await;
    }
    if let Some(en) = body.enabled {
        if before["enabled"].as_bool() != Some(en) {
            log_event(&pool, Some(id), &uname, Some(&ctx),
                if en { "enable" } else { "disable" }, "").await;
        }
    }
    user["protocols"] = json!(enabled_protocols(&pool, id).await);
    user["inbound_ids"] = json!(inbounds::user_inbound_ids(&pool, id).await);
    Ok(Json(user))
}

pub async fn delete(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = fetch_user_scoped(&pool, &ctx, id).await?;
    let uname = user["username"].as_str().unwrap_or("").to_string();
    // Event first: FK ON DELETE SET NULL keeps the snapshot history.
    log_event(&pool, Some(id), &uname, Some(&ctx), "delete", "").await;
    sqlx::query("DELETE FROM users WHERE id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.delete", &uname, "").await;
    Ok(Json(json!({"ok": true})))
}

async fn set_enabled(state: &AppState, ctx: &AdminCtx, id: i64, enabled: bool) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = fetch_user_scoped(&pool, ctx, id).await?;
    sqlx::query("UPDATE users SET enabled=?,updated_at=? WHERE id=?")
        .bind(enabled as i64).bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), if enabled { "user.enable" } else { "user.disable" },
        &id.to_string(), "").await;
    log_event(&pool, Some(id), user["username"].as_str().unwrap_or(""), Some(ctx),
        if enabled { "enable" } else { "disable" }, "").await;
    Ok(Json(fetch_user(&pool, id).await?))
}
pub async fn enable(State(s): State<AppState>, Extension(c): Extension<AdminCtx>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>> { set_enabled(&s, &c, id, true).await }
pub async fn disable(State(s): State<AppState>, Extension(c): Extension<AdminCtx>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>> { set_enabled(&s, &c, id, false).await }

#[derive(Deserialize)]
pub struct ExtendBody { pub days: i64 }
pub async fn extend(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(id): Path<i64>, Json(body): Json<ExtendBody>,
) -> ApiResult<Json<Value>> {
    if body.days == 0 || body.days.abs() > 3650 { return Err(ApiError::bad("invalid days")); }
    if body.days > 0 { operators::enforce_credit(&ctx)?; }
    let pool = state.pool().await;
    let user = fetch_user_scoped(&pool, &ctx, id).await?;
    let base = user["expires_at"].as_i64().filter(|e| *e > now()).unwrap_or_else(now);
    let new_exp = base + body.days * 86400;
    sqlx::query("UPDATE users SET expires_at=?,updated_at=? WHERE id=?")
        .bind(new_exp).bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.extend", &id.to_string(),
        &format!("{} days", body.days)).await;
    log_event(&pool, Some(id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "extend", &format!("{} days", body.days)).await;
    Ok(Json(fetch_user(&pool, id).await?))
}

#[derive(Deserialize, Default)]
pub struct AddVolumeBody {
    pub gb: Option<f64>,
    /// Frontend shape: raw bytes to add.
    pub volume_bytes: Option<i64>,
}
impl AddVolumeBody {
    fn delta_bytes(&self) -> ApiResult<i64> {
        if let Some(b) = self.volume_bytes {
            if b == 0 || b.abs() > 100_000i64 * 1024 * 1024 * 1024 {
                return Err(ApiError::bad("invalid volume_bytes"));
            }
            return Ok(b);
        }
        match self.gb {
            Some(gb) if gb != 0.0 && gb.abs() <= 100_000.0 => Ok(gb_to_bytes(gb)),
            _ => Err(ApiError::bad("provide gb or volume_bytes")),
        }
    }
}
pub async fn add_volume(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(id): Path<i64>, Json(body): Json<AddVolumeBody>,
) -> ApiResult<Json<Value>> {
    let delta = body.delta_bytes()?;
    if delta > 0 { operators::enforce_credit(&ctx)?; }
    let pool = state.pool().await;
    let user = fetch_user_scoped(&pool, &ctx, id).await?;
    let current = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    // Unlimited (0) stays unlimited unless a finite limit is set via update.
    let new_limit = if current == 0 { 0 } else { (current + delta).max(0) };
    if let Some(owner_id) = user["owner_admin_id"].as_i64() {
        operators::enforce_volume_quota(&pool, owner_id, Some(id), new_limit).await?;
    }
    sqlx::query("UPDATE users SET volume_limit_bytes=?,updated_at=? WHERE id=?")
        .bind(new_limit).bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.add_volume", &id.to_string(),
        &format!("{delta} bytes")).await;
    log_event(&pool, Some(id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "add_volume", &format!("{delta} bytes")).await;
    Ok(Json(fetch_user(&pool, id).await?))
}

pub async fn reset_usage(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = fetch_user_scoped(&pool, &ctx, id).await?;
    sqlx::query("UPDATE users SET upload_bytes=0,download_bytes=0,updated_at=? WHERE id=?")
        .bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.reset_usage", &id.to_string(), "").await;
    log_event(&pool, Some(id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "reset_usage", "").await;
    Ok(Json(fetch_user(&pool, id).await?))
}

#[derive(Deserialize)]
pub struct BulkBody {
    pub action: String,
    pub ids: Vec<i64>,
    pub days: Option<i64>,
    pub gb: Option<f64>,
    pub volume_bytes: Option<i64>,
}
pub async fn bulk(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Json(body): Json<BulkBody>,
) -> ApiResult<Json<Value>> {
    if body.ids.is_empty() || body.ids.len() > 1000 { return Err(ApiError::bad("invalid ids")); }
    let action = body.action.as_str();
    if !["enable", "disable", "delete", "extend", "add_volume", "reset_usage", "reset-usage"]
        .contains(&action) {
        return Err(ApiError::bad(
            "action must be enable|disable|delete|extend|add_volume|reset_usage"));
    }
    let delta = if action == "add_volume" {
        Some(AddVolumeBody { gb: body.gb, volume_bytes: body.volume_bytes }.delta_bytes()?)
    } else { None };
    if action == "extend" {
        match body.days {
            Some(d) if d != 0 && d.abs() <= 3650 => {}
            _ => return Err(ApiError::bad("extend requires days")),
        }
    }
    if (action == "extend" && body.days.unwrap_or(0) > 0)
        || (action == "add_volume" && delta.unwrap_or(0) > 0) {
        operators::enforce_credit(&ctx)?;
    }
    let pool = state.pool().await;
    // Dedupe, then pre-validate ownership of every id: a bulk touching
    // another operator's user changes nothing at all.
    let mut ids: Vec<i64> = vec![];
    for id in &body.ids { if !ids.contains(id) { ids.push(*id); } }
    let mut targets: Vec<Value> = vec![];
    for id in &ids {
        targets.push(fetch_user_scoped(&pool, &ctx, *id).await?);
    }
    // Quota pre-check for add_volume, grouped by owning account.
    if action == "add_volume" {
        let d = delta.unwrap_or(0);
        let mut by_owner: HashMap<i64, Vec<&Value>> = HashMap::new();
        for u in &targets {
            if let Some(oid) = u["owner_admin_id"].as_i64() {
                by_owner.entry(oid).or_default().push(u);
            }
        }
        for (oid, group) in by_owner {
            // Resulting allocation if every finite user grows by d
            // (unlimited users stay unlimited -> quota check refuses
            // them under a finite quota via enforce on a 0 limit).
            let (allocated, _cnt, _unlim) = operators::allocation(&pool, oid, None).await?;
            let mut new_allocated = allocated;
            for u in &group {
                let cur = u["volume_limit_bytes"].as_i64().unwrap_or(0);
                if cur == 0 {
                    operators::enforce_volume_quota(&pool, oid, u["id"].as_i64(), 0).await?;
                } else {
                    new_allocated += (cur + d).max(0) - cur;
                }
            }
            // Reuse the pure check against the account quota by asking
            // enforce with a synthetic single-user view: allocated of
            // others = new_allocated - first user's new limit.
            if let Some(first) = group.iter().find(|u| u["volume_limit_bytes"].as_i64().unwrap_or(0) > 0) {
                let first_new = (first["volume_limit_bytes"].as_i64().unwrap_or(0) + d).max(0);
                // Temporarily verify total fits: check via quota row.
                let quota: i64 = sqlx::query_scalar(
                    "SELECT quota_volume_bytes FROM admins WHERE id=?")
                    .bind(oid).fetch_optional(&pool).await?.unwrap_or(0);
                let role: String = sqlx::query_scalar("SELECT role FROM admins WHERE id=?")
                    .bind(oid).fetch_optional(&pool).await?.unwrap_or_default();
                if role != "owner" {
                    operators::check_volume_quota(quota, new_allocated - first_new, first_new)
                        .map_err(ApiError::forbidden)?;
                }
            }
        }
    }
    let mut affected = 0u64;
    for (id, target) in ids.iter().zip(targets.iter()) {
        let uname = target["username"].as_str().unwrap_or("").to_string();
        if action == "delete" {
            log_event(&pool, Some(*id), &uname, Some(&ctx), "bulk_delete", "").await;
        }
        let res = match action {
            "enable" => sqlx::query("UPDATE users SET enabled=1,updated_at=? WHERE id=?")
                .bind(now()).bind(id).execute(&pool).await?,
            "disable" => sqlx::query("UPDATE users SET enabled=0,updated_at=? WHERE id=?")
                .bind(now()).bind(id).execute(&pool).await?,
            "delete" => sqlx::query("DELETE FROM users WHERE id=?").bind(id).execute(&pool).await?,
            "extend" => sqlx::query(
                "UPDATE users SET expires_at=(CASE WHEN expires_at IS NOT NULL AND expires_at>? \
                     THEN expires_at ELSE ? END)+?, updated_at=? WHERE id=?")
                .bind(now()).bind(now()).bind(body.days.unwrap_or(0) * 86400)
                .bind(now()).bind(id).execute(&pool).await?,
            "add_volume" => sqlx::query(
                "UPDATE users SET volume_limit_bytes=(CASE WHEN volume_limit_bytes=0 THEN 0 \
                     ELSE MAX(volume_limit_bytes+?,0) END), updated_at=? WHERE id=?")
                .bind(delta.unwrap_or(0)).bind(now()).bind(id).execute(&pool).await?,
            _ => sqlx::query("UPDATE users SET upload_bytes=0,download_bytes=0,updated_at=? WHERE id=?")
                .bind(now()).bind(id).execute(&pool).await?,
        };
        affected += res.rows_affected();
        if action != "delete" && res.rows_affected() > 0 {
            let detail = match action {
                "extend" => format!("{} days", body.days.unwrap_or(0)),
                "add_volume" => format!("{} bytes", delta.unwrap_or(0)),
                _ => String::new(),
            };
            log_event(&pool, Some(*id), &uname, Some(&ctx),
                &format!("bulk_{}", action.replace('-', "_")), &detail).await;
        }
    }
    audit::log(&pool, Some(ctx.admin_id), "user.bulk", action,
        &format!("{} users", ids.len())).await;
    Ok(Json(json!({"ok": true, "affected": affected})))
}

/// CSV field escaping (pure).
pub fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub fn users_csv(users: &[Value]) -> String {
    let mut out = String::from(
        "id,username,note,status,enabled,owner_admin_id,start_at,expires_at,device_limit,\
         volume_limit_bytes,upload_bytes,download_bytes,used_bytes,expiry_message,\
         speed_limit_up_kbps,speed_limit_down_kbps,created_at,updated_at\n");
    for u in users {
        let cell = |v: &Value| match v {
            Value::Null => String::new(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let fields = ["id", "username", "note", "status", "enabled", "owner_admin_id",
                      "start_at", "expires_at", "device_limit", "volume_limit_bytes",
                      "upload_bytes", "download_bytes", "used_bytes", "expiry_message",
                      "speed_limit_up_kbps", "speed_limit_down_kbps",
                      "created_at", "updated_at"];
        out.push_str(&fields.iter().map(|f| csv_escape(&cell(&u[*f])))
            .collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// GET /api/users/export.csv — scoped by role, no credentials.
pub async fn export_csv(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Response>
{
    let pool = state.pool().await;
    let rows = if ctx.is_operator() {
        sqlx::query("SELECT * FROM users WHERE owner_admin_id=? ORDER BY id")
            .bind(ctx.admin_id).fetch_all(&pool).await?
    } else {
        sqlx::query("SELECT * FROM users ORDER BY id").fetch_all(&pool).await?
    };
    let users: Vec<Value> = rows.iter().map(row_to_json).collect();
    let mut resp = users_csv(&users).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, "text/csv; charset=utf-8".parse().unwrap());
    resp.headers_mut().insert(header::CONTENT_DISPOSITION,
        "attachment; filename=\"vireon-users.csv\"".parse().unwrap());
    Ok(resp)
}

/// POST /api/users/maintenance — owner/admin: disable expired and
/// volume-exceeded users (not not_started/disabled), with events.
pub async fn maintenance(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_full() { return Err(ApiError::forbidden("owner/admin only")); }
    let pool = state.pool().await;
    let rows = sqlx::query("SELECT * FROM users WHERE enabled=1 ORDER BY id")
        .fetch_all(&pool).await?;
    let at = now();
    let mut disabled_ids: Vec<i64> = vec![];
    let (mut expired, mut volume_exceeded) = (0i64, 0i64);
    for r in &rows {
        let u = row_to_json(r);
        let used = u["used_bytes"].as_i64().unwrap_or(0);
        if let Some(reason) = maintenance_reason(
            true, u["start_at"].as_i64(), u["expires_at"].as_i64(),
            u["volume_limit_bytes"].as_i64().unwrap_or(0), used, at) {
            let id = u["id"].as_i64().unwrap_or(0);
            sqlx::query("UPDATE users SET enabled=0,updated_at=? WHERE id=?")
                .bind(at).bind(id).execute(&pool).await?;
            log_event(&pool, Some(id), u["username"].as_str().unwrap_or(""), Some(&ctx),
                "maintenance_disable", reason).await;
            match reason { "expired" => expired += 1, _ => volume_exceeded += 1 }
            disabled_ids.push(id);
        }
    }
    audit::log(&pool, Some(ctx.admin_id), "user.maintenance", "",
        &format!("disabled {} (expired {expired}, volume_exceeded {volume_exceeded})",
                 disabled_ids.len())).await;
    Ok(Json(json!({"ok": true, "disabled": disabled_ids.len(),
                   "expired": expired, "volume_exceeded": volume_exceeded,
                   "user_ids": disabled_ids})))
}

/// Per-protocol client links for a user (admin only).
pub async fn links(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                   Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access credentials")); }
    let pool = state.pool().await;
    let user = fetch_user_scoped(&pool, &ctx, id).await?;
    let links = subscriptions::build_links(&pool, &user).await?;
    let mut map = serde_json::Map::new();
    for (proto, link) in links { map.insert(proto, json!(link)); }
    Ok(Json(json!({"user_id": id, "username": user["username"], "links": map})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn iso8601_parsing() {
        assert_eq!(parse_iso8601("2030-01-02T00:00:00Z"), Some(1_893_542_400));
        assert_eq!(parse_iso8601("2030-01-02"), Some(1_893_542_400));
        assert_eq!(parse_iso8601("2030-01-02T03:30:00+03:30"), Some(1_893_542_400));
        assert_eq!(parse_iso8601("2030-01-01T19:00:00-05:00"), Some(1_893_542_400));
        assert_eq!(parse_iso8601("1893542400"), Some(1_893_542_400));
        assert_eq!(parse_iso8601("not-a-date"), None);
        assert_eq!(parse_iso8601("2030-13-02"), None);
    }

    #[test]
    fn status_precedence_and_maintenance() {
        let base = json!({"enabled": true, "start_at": 2000, "expires_at": 500,
                          "volume_limit_bytes": 10, "upload_bytes": 10, "download_bytes": 0});
        assert_eq!(user_status_at(&base, 1000), "not_started");
        let mut u = base.clone(); u["start_at"] = json!(900);
        assert_eq!(user_status_at(&u, 1000), "expired");
        u["expires_at"] = json!(5000);
        assert_eq!(user_status_at(&u, 1000), "volume_exceeded");
        u["upload_bytes"] = json!(1);
        assert_eq!(user_status_at(&u, 1000), "active");
        u["enabled"] = json!(false);
        assert_eq!(user_status_at(&u, 1000), "disabled");
        assert_eq!(maintenance_reason(true, Some(2000), Some(500), 0, 0, 1000), None);
        assert_eq!(maintenance_reason(true, None, Some(500), 0, 0, 1000), Some("expired"));
        assert_eq!(maintenance_reason(true, None, None, 10, 10, 1000), Some("volume_exceeded"));
        assert_eq!(maintenance_reason(false, None, Some(500), 0, 0, 1000), None);
        assert_eq!(maintenance_reason(true, None, Some(5000), 10, 1, 1000), None);
    }
    #[test]
    fn speed_limit_conversion() {
        assert_eq!(mbps_to_kbps(0.0).unwrap(), 0);
        assert_eq!(mbps_to_kbps(0.5).unwrap(), 500);
        assert_eq!(mbps_to_kbps(10.0).unwrap(), 10_000);
        assert!(mbps_to_kbps(-1.0).is_err());
        assert!(mbps_to_kbps(f64::NAN).is_err());
        assert!(mbps_to_kbps(20_000.0).is_err());
        assert_eq!(resolve_speed(Some(250), Some(9.0)).unwrap(), Some(250));
        assert_eq!(resolve_speed(None, None).unwrap(), None);
        assert!(resolve_speed(Some(-5), None).is_err());
    }
    #[test]
    fn csv_escaping() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        let csv = users_csv(&[json!({"id": 1, "username": "a,b", "status": "active",
            "enabled": true, "note": "x\"y"})]);
        assert!(csv.starts_with("id,username,"));
        assert!(csv.contains("\"a,b\""));
    }
}
