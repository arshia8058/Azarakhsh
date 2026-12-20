use crate::{audit, auth::AdminCtx, now, protocols, subscriptions, telegram, ApiError, ApiResult, AppState};
use axum::{extract::{Path, Query, State}, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

pub fn user_status(u: &Value) -> &'static str {
    if !u["enabled"].as_bool().unwrap_or(false) { return "disabled"; }
    let exp = u["expires_at"].as_i64();
    if let Some(e) = exp { if e > 0 && e <= now() { return "expired"; } }
    let limit = u["volume_limit_bytes"].as_i64().unwrap_or(0);
    let used = u["upload_bytes"].as_i64().unwrap_or(0) + u["download_bytes"].as_i64().unwrap_or(0);
    if limit > 0 && used >= limit { return "volume_exceeded"; }
    "active"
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
    });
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
fn de_present_flextime<'de, D>(deserializer: D) -> Result<Option<Option<FlexTime>>, D::Error>
where D: serde::Deserializer<'de> {
    Option::<FlexTime>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct ListQ {
    pub search: Option<String>, pub enabled: Option<bool>, pub status: Option<String>,
    pub limit: Option<i64>, pub offset: Option<i64>,
    pub page: Option<i64>, pub per_page: Option<i64>,
}

pub async fn list(State(state): State<AppState>, Query(q): Query<ListQ>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let mut where_sql = String::from(" WHERE 1=1");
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
        Some("expired") => {
            where_sql.push_str(" AND enabled=1 AND expires_at IS NOT NULL AND expires_at>0 AND expires_at<=?");
            status_binds.push(t);
        }
        Some("volume_exceeded") => {
            where_sql.push_str(" AND enabled=1 AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
                                 AND volume_limit_bytes>0 AND upload_bytes+download_bytes>=volume_limit_bytes");
            status_binds.push(t);
        }
        Some("active") => {
            where_sql.push_str(" AND enabled=1 AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
                                 AND (volume_limit_bytes=0 OR upload_bytes+download_bytes<volume_limit_bytes)");
            status_binds.push(t);
        }
        Some(other) => return Err(ApiError::bad(format!("unknown status filter: {other}"))),
    }
    let per_page = q.per_page.or(q.limit).unwrap_or(200).clamp(1, 1000);
    let page = q.page.unwrap_or(1).max(1);
    let offset = q.offset.unwrap_or_else(|| (page - 1) * per_page).max(0);

    let count_sql = format!("SELECT COUNT(*) FROM users{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &search_binds { count_q = count_q.bind(b); }
    for b in &status_binds { count_q = count_q.bind(b); }
    let total: i64 = count_q.fetch_one(&pool).await?;

    let sql = format!("SELECT * FROM users{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&sql);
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
            by_user.entry(r.get::<i64, _>("user_id"))
                .or_default().push(r.get::<String, _>("protocol"));
        }
        for item in &mut items {
            let mut protos = by_user.remove(&item["id"].as_i64().unwrap_or(0)).unwrap_or_default();
            protos.sort_by_key(|p| protocols::PROTOCOLS.iter().position(|x| x == p).unwrap_or(99));
            item["protocols"] = json!(protos);
        }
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
        .or_else(|| duration.map(|d| now() + d * 86400));
    let volume = body.volume_limit_bytes.or(body.volume_bytes)
        .or_else(|| body.volume_gb.map(gb_to_bytes)).unwrap_or(0).max(0);
    let pool = state.pool().await;
    let id = sqlx::query(
        "INSERT INTO users(username,note,enabled,expires_at,volume_limit_bytes,created_at,updated_at) \
         VALUES(?,?,?,?,?,?,?)")
        .bind(&username).bind(body.note.clone().unwrap_or_default())
        .bind(if body.enabled.unwrap_or(true) { 1 } else { 0 })
        .bind(expires_at).bind(volume).bind(now()).bind(now())
        .execute(&pool).await?.last_insert_rowid();
    for (proto, cred, extra) in protocols::generate_credentials(id) {
        let enabled = body.protocols.as_ref()
            .map(|list| list.iter().any(|p| p == &proto)).unwrap_or(true);
        sqlx::query("INSERT INTO user_protocols(user_id,protocol,credential,extra_json,enabled) VALUES(?,?,?,?,?)")
            .bind(id).bind(proto).bind(cred).bind(extra.to_string())
            .bind(enabled as i64)
            .execute(&pool).await?;
    }
    // Issue initial subscription token (shown once, stored hashed)
    let token = subscriptions::issue_token(&pool, id).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.create", &username, "").await;
    telegram::notify(&state, format!("👤 کاربر جدید ساخته شد: {username}")).await;
    let mut user = fetch_user(&pool, id).await?;
    user["protocols"] = json!(enabled_protocols(&pool, id).await);
    user["subscription_token"] = json!(token);
    user["subscription_url"] = json!(format!("/sub/{token}"));
    Ok(Json(user))
}

async fn enabled_protocols(pool: &SqlitePool, user_id: i64) -> Vec<String> {
    let rows = sqlx::query("SELECT protocol FROM user_protocols WHERE user_id=? AND enabled=1")
        .bind(user_id).fetch_all(pool).await.unwrap_or_default();
    let mut protos: Vec<String> = rows.iter().map(|r| r.get::<String, _>("protocol")).collect();
    protos.sort_by_key(|p| protocols::PROTOCOLS.iter().position(|x| x == p).unwrap_or(99));
    protos
}

pub async fn detail(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let mut user = fetch_user(&pool, id).await?;
    let rows = sqlx::query("SELECT protocol,enabled FROM user_protocols WHERE user_id=?")
        .bind(id).fetch_all(&pool).await?;
    let mut proto_rows: Vec<(String, bool)> = rows.iter()
        .map(|r| (r.get::<String, _>("protocol"), r.get::<i64, _>("enabled") != 0)).collect();
    proto_rows.sort_by_key(|(p, _)| protocols::PROTOCOLS.iter().position(|x| x == p).unwrap_or(99));
    user["protocols"] = json!(proto_rows.iter().map(|(p, en)| json!({
        "id": p, "protocol": p, "enabled": en,
        "status": if *en { "enabled" } else { "disabled" },
    })).collect::<Vec<_>>());
    // Frontend-shaped configs: real links for enabled protocols.
    let links: HashMap<String, String> = subscriptions::build_links(&pool, &user).await?
        .into_iter().collect();
    user["configs"] = json!(proto_rows.iter().map(|(p, en)| {
        let link = links.get(p).cloned().unwrap_or_default();
        // OpenVPN is file-based: enabled with no link (see .ovpn download).
        let has = links.contains_key(p) || p == "openvpn";
        json!({"id": p, "protocol": p, "config": link, "link": link,
               "enabled": *en && has,
               "status": if *en && has { "enabled" } else { "disabled" }})
    }).collect::<Vec<_>>());
    let username = user["username"].as_str().unwrap_or("").to_string();
    let activity = sqlx::query(
        "SELECT id,action,target,detail,created_at FROM audit_log \
         WHERE target=? OR target=? ORDER BY id DESC LIMIT 20")
        .bind(&username).bind(id.to_string()).fetch_all(&pool).await.unwrap_or_default();
    user["activity"] = json!(activity.iter().map(|r| {
        let detail: String = r.get("detail");
        let target: String = r.get("target");
        json!({"id": r.get::<i64, _>("id"), "type": r.get::<String, _>("action"),
               "action": r.get::<String, _>("action"), "target": target,
               "message": if detail.is_empty() { target } else { detail },
               "created_at": r.get::<i64, _>("created_at")})
    }).collect::<Vec<_>>());
    user["subscription"] = subscriptions::status_json(&pool, id).await;
    Ok(Json(user))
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
}

pub async fn update(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(id): Path<i64>, Json(body): Json<UpdateUser>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    fetch_user(&pool, id).await?;
    if let Some(name) = body.username.as_deref().or(body.name.as_deref()) {
        let name = name.trim();
        validate_username(name)?;
        sqlx::query("UPDATE users SET username=? WHERE id=?").bind(name).bind(id).execute(&pool).await?;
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
                if !(0..=36_500).contains(&d) { return Err(ApiError::bad("invalid duration_days")); }
                sqlx::query("UPDATE users SET expires_at=? WHERE id=?")
                    .bind(now() + d * 86400).bind(id).execute(&pool).await?;
            }
        }
    }
    let volume = body.volume_limit_bytes.or(body.volume_bytes)
        .or_else(|| body.volume_gb.map(gb_to_bytes));
    if let Some(v) = volume {
        sqlx::query("UPDATE users SET volume_limit_bytes=? WHERE id=?").bind(v.max(0)).bind(id).execute(&pool).await?;
    }
    if let Some(list) = &body.protocols {
        validate_protocol_list(list)?;
        // Backfill credentials for protocols added after this user was
        // created (e.g. OpenVPN) before toggling enabled flags.
        for (proto, cred, extra) in protocols::generate_credentials(id) {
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
    sqlx::query("UPDATE users SET updated_at=? WHERE id=?").bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.update", &id.to_string(), "").await;
    let mut user = fetch_user(&pool, id).await?;
    user["protocols"] = json!(enabled_protocols(&pool, id).await);
    Ok(Json(user))
}

pub async fn delete(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = fetch_user(&pool, id).await?;
    sqlx::query("DELETE FROM users WHERE id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.delete",
        user["username"].as_str().unwrap_or(""), "").await;
    Ok(Json(json!({"ok": true})))
}

async fn set_enabled(state: &AppState, ctx: &AdminCtx, id: i64, enabled: bool) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    fetch_user(&pool, id).await?;
    sqlx::query("UPDATE users SET enabled=?,updated_at=? WHERE id=?")
        .bind(enabled as i64).bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), if enabled { "user.enable" } else { "user.disable" },
        &id.to_string(), "").await;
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
    let pool = state.pool().await;
    let user = fetch_user(&pool, id).await?;
    let base = user["expires_at"].as_i64().filter(|e| *e > now()).unwrap_or_else(now);
    let new_exp = base + body.days * 86400;
    sqlx::query("UPDATE users SET expires_at=?,updated_at=? WHERE id=?")
        .bind(new_exp).bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.extend", &id.to_string(),
        &format!("{} days", body.days)).await;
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
    let pool = state.pool().await;
    let user = fetch_user(&pool, id).await?;
    let current = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    // Unlimited (0) stays unlimited unless a finite limit is set via update.
    let new_limit = if current == 0 { 0 } else { (current + delta).max(0) };
    sqlx::query("UPDATE users SET volume_limit_bytes=?,updated_at=? WHERE id=?")
        .bind(new_limit).bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.add_volume", &id.to_string(),
        &format!("{delta} bytes")).await;
    Ok(Json(fetch_user(&pool, id).await?))
}

pub async fn reset_usage(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    fetch_user(&pool, id).await?;
    sqlx::query("UPDATE users SET upload_bytes=0,download_bytes=0,updated_at=? WHERE id=?")
        .bind(now()).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "user.reset_usage", &id.to_string(), "").await;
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
    let pool = state.pool().await;
    let mut affected = 0u64;
    for id in &body.ids {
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
    }
    audit::log(&pool, Some(ctx.admin_id), "user.bulk", action,
        &format!("{} users", body.ids.len())).await;
    Ok(Json(json!({"ok": true, "affected": affected})))
}

/// Per-protocol client links for a user (admin only).
pub async fn links(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = fetch_user(&pool, id).await?;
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
}
