//! Audit log + structured application log.
//!
//! Two stores, deliberately separate:
//! - `audit_log`: who did what (admin actions), shown on the Audit page.
//! - `app_logs`: structured operational log with level
//!   (INFO/WARN/ERROR/CRITICAL) and service/protocol/username
//!   dimensions, fed by the request-log middleware and by explicit
//!   events (auth, quota, disconnect, telegram, telemetry). Filterable
//!   via `GET /api/logs?level=&protocol=&user=&service=&q=`.
//!
//! Failures here are never silent: a failed audit/structured insert is
//! emitted to stderr via tracing at ERROR/CRITICAL, and the
//! transaction-scoped variants (`log_on`, `log_event_on`) return the
//! error so the caller's transaction rolls back instead of committing
//! a mutation with no audit trail.
//!
//! Secrets are redacted before anything is stored: Telegram bot
//! tokens (`bot<id>:<secret>` in URLs), bearer tokens and
//! `token=`/`password=` style pairs never reach either table.
use crate::{now, ApiResult};
use axum::{extract::{Query, Request, State}, http::StatusCode,
           middleware::Next, response::Response, Extension, Json};
use serde::Deserialize;
use sqlx::{Row, SqlitePool};
use std::time::Instant;

pub const LEVELS: [&str; 4] = ["INFO", "WARN", "ERROR", "CRITICAL"];

pub fn normalize_level(level: &str) -> &'static str {
    match level.trim().to_ascii_uppercase().as_str() {
        "WARN" | "WARNING" => "WARN",
        "ERROR" | "ERR" => "ERROR",
        "CRITICAL" | "FATAL" => "CRITICAL",
        _ => "INFO",
    }
}

/// Redact secrets from free text before it is stored or returned.
/// Covers Telegram bot tokens in URLs (`.../bot123456:AAE.../...`),
/// bare bot-token shapes, `Authorization: Bearer ...`, and
/// `token=`/`password=`/`secret=` key-value pairs.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        // Telegram bot token: digits ':' then >=20 token chars, either
        // bare or after "bot" in a URL. Require the digit run to look
        // like a bot id (5+ digits) to avoid eating timestamps.
        let digit_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_len >= 5 && rest.as_bytes().get(digit_len) == Some(&b':') {
            let secret_len = rest[digit_len + 1..].bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if secret_len >= 20 {
                out.push_str("[redacted]");
                i += digit_len + 1 + secret_len;
                continue;
            }
        }
        // key=value / key: value secrets
        let lower_rest = rest.to_ascii_lowercase();
        let mut consumed = false;
        for key in ["token", "password", "passwd", "secret", "api_key", "apikey",
                    "authorization"] {
            if lower_rest.starts_with(key) {
                let after = &rest[key.len()..];
                let after_trim = after.trim_start_matches([' ', '\t']);
                if let Some(v) = after_trim.strip_prefix(['=', ':']) {
                    let v = v.trim_start_matches([' ', '\t']);
                    let v = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))
                        .unwrap_or(v);
                    let vlen = v.bytes()
                        .take_while(|b| !b.is_ascii_whitespace() && *b != b'&'
                            && *b != b'"' && *b != b'\'' && *b != b',' && *b != b';')
                        .count();
                    if vlen >= 4 {
                        let head_len = rest.len() - v.len();
                        out.push_str(&rest[..head_len]);
                        out.push_str("[redacted]");
                        i += head_len + vlen;
                        consumed = true;
                    }
                }
                break;
            }
        }
        if consumed { continue; }
        // Bearer <token> without a key.
        if lower_rest.starts_with("bearer ") {
            let v = &rest[7..];
            let vlen = v.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                .count();
            if vlen >= 16 {
                out.push_str("Bearer [redacted]");
                i += 7 + vlen;
                continue;
            }
        }
        let ch_len = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&rest[..ch_len]);
        i += ch_len;
    }
    out
}

fn clean(s: &str, max_chars: usize) -> String {
    redact_secrets(s).chars().take(max_chars).collect()
}

// ---------- audit log ----------

/// Insert one audit row on any executor (pool or transaction).
/// Transaction callers must propagate the error so a mutation never
/// commits without its audit row.
pub async fn log_on<'c, E>(exec: E, admin_id: Option<i64>, action: &str,
                           target: &str, detail: &str) -> Result<(), sqlx::Error>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    sqlx::query("INSERT INTO audit_log(admin_id,action,target,detail,created_at) VALUES(?,?,?,?,?)")
        .bind(admin_id).bind(action).bind(clean(target, 512)).bind(clean(detail, 2000))
        .bind(now())
        .execute(exec).await?;
    Ok(())
}

/// Best-effort audit for non-transactional callers. Returns false (and
/// logs CRITICAL to stderr + the structured log) when the insert
/// fails — never silent.
pub async fn log(pool: &SqlitePool, admin_id: Option<i64>, action: &str,
                 target: &str, detail: &str) -> bool {
    match log_on(pool, admin_id, action, target, detail).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(action, target, "CRITICAL audit log insert failed: {e}");
            log_event(pool, "CRITICAL", "audit", "", "", "",
                      "audit_insert_failed",
                      &format!("audit insert failed for {action}: {e}"), "").await;
            false
        }
    }
}

// ---------- structured log ----------

#[derive(Default, Clone)]
pub struct LogEntry {
    pub level: &'static str,
    pub service: String,
    pub protocol: String,
    pub username: String,
    pub actor: String,
    pub event: String,
    pub message: String,
    pub detail: String,
    pub request_id: String,
    pub method: String,
    pub path: String,
    pub status: Option<i64>,
    pub duration_ms: Option<i64>,
}

impl LogEntry {
    pub fn new(level: &'static str, service: &str, event: &str, message: String) -> Self {
        Self { level, service: service.to_string(), event: event.to_string(),
               message, ..Default::default() }
    }
    pub fn protocol(mut self, p: &str) -> Self { self.protocol = p.to_string(); self }
    pub fn user(mut self, u: &str) -> Self { self.username = u.to_string(); self }
    pub fn actor(mut self, a: &str) -> Self { self.actor = a.to_string(); self }
    pub fn detail(mut self, d: &str) -> Self { self.detail = d.to_string(); self }
}

pub async fn log_entry_on<'c, E>(exec: E, e: &LogEntry) -> Result<(), sqlx::Error>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    sqlx::query(
        "INSERT INTO app_logs(created_at,level,service,protocol,username,actor,event,\
                              message,detail,request_id,method,path,status,duration_ms) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(now()).bind(normalize_level(e.level))
        .bind(clean(&e.service, 64)).bind(clean(&e.protocol.to_ascii_lowercase(), 32))
        .bind(clean(&e.username, 64)).bind(clean(&e.actor, 64))
        .bind(clean(&e.event, 128)).bind(clean(&e.message, 2000))
        .bind(clean(&e.detail, 2000)).bind(clean(&e.request_id, 64))
        .bind(clean(&e.method, 16)).bind(clean(&e.path, 512))
        .bind(e.status).bind(e.duration_ms)
        .execute(exec).await?;
    Ok(())
}

/// Best-effort structured log; failure is reported on stderr.
pub async fn log_entry(pool: &SqlitePool, e: &LogEntry) -> bool {
    match log_entry_on(pool, e).await {
        Ok(()) => {
            // Bounded retention: opportunistically drop >30d rows in
            // small batches (indexed; no-op when nothing is old).
            let _ = sqlx::query(
                "DELETE FROM app_logs WHERE id IN \
                 (SELECT id FROM app_logs WHERE created_at<? ORDER BY id LIMIT 200)")
                .bind(now() - 30 * 86_400).execute(pool).await;
            true
        }
        Err(err) => {
            tracing::error!(event = %e.event, service = %e.service,
                            "structured log insert failed: {err}");
            false
        }
    }
}

/// Convenience wrapper for the common shape.
#[allow(clippy::too_many_arguments)]
pub async fn log_event(pool: &SqlitePool, level: &str, service: &str, protocol: &str,
                       username: &str, actor: &str, event: &str,
                       message: &str, detail: &str) -> bool {
    let entry = LogEntry {
        level: normalize_level(level), service: service.to_string(),
        protocol: protocol.to_string(), username: username.to_string(),
        actor: actor.to_string(), event: event.to_string(),
        message: message.to_string(), detail: detail.to_string(),
        ..Default::default()
    };
    log_entry(pool, &entry).await
}

// ---------- request log middleware ----------

/// Redact a request path for logging: subscription tokens and other
/// long opaque segments never reach the log; query strings are dropped.
pub fn redact_path(path: &str) -> String {
    let mut parts: Vec<String> = vec![];
    let mut prev = "";
    for seg in path.split('/') {
        if prev == "sub" && !seg.is_empty() {
            parts.push("[redacted]".to_string());
        } else if seg.len() >= 32
            && seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
            parts.push("[redacted]".to_string());
        } else {
            parts.push(seg.to_string());
        }
        if !seg.is_empty() { prev = seg; }
    }
    parts.join("/")
}

pub fn level_for_status(status: StatusCode) -> &'static str {
    if status.is_server_error() { "ERROR" }
    else if status.is_client_error() { "WARN" }
    else { "INFO" }
}

/// Request log middleware: one structured row per API/sub request with
/// method, redacted path, status, duration and request id. The actor
/// username is passed by require_auth via an internal header that is
/// stripped here and never reaches the client.
pub async fn request_log(State(state): State<crate::AppState>, req: Request, next: Next)
    -> Response
{
    let path = req.uri().path().to_string();
    if !path.starts_with("/api/") && !path.starts_with("/sub/") {
        return next.run(req).await;
    }
    let method = req.method().to_string();
    let request_id = crate::random_hex(8);
    let started = Instant::now();
    let mut resp = next.run(req).await;
    let actor = resp.headers_mut().remove("x-vireon-actor")
        .and_then(|v| v.to_str().ok().map(|s| s.to_string()))
        .unwrap_or_default();
    let status = resp.status();
    let duration_ms = started.elapsed().as_millis() as i64;
    let entry = LogEntry {
        level: level_for_status(status),
        service: "http".to_string(),
        actor: actor.clone(),
        username: actor,
        event: "http_request".to_string(),
        message: format!("{method} {} -> {} ({duration_ms}ms)",
                         redact_path(&path), status.as_u16()),
        request_id: request_id.clone(),
        method,
        path: redact_path(&path),
        status: Some(status.as_u16() as i64),
        duration_ms: Some(duration_ms),
        ..Default::default()
    };
    // Weak-VPS write amplification: successful GET polls (dashboard,
    // users, heartbeat reads, subscription fetches) are not DB-logged;
    // mutations and every WARN/ERROR still are.
    if !(entry.method == "GET" && status.is_success()) {
        let pool = state.pool().await;
        log_entry(&pool, &entry).await;
    }
    if let Ok(v) = request_id.parse() {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

// ---------- audit list API ----------

#[derive(Deserialize)]
pub struct ListQ {
    pub limit: Option<i64>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub search: Option<String>,
}

pub async fn list(State(state): State<crate::AppState>,
                  Extension(ctx): Extension<crate::auth::AdminCtx>, Query(q): Query<ListQ>)
    -> ApiResult<Json<serde_json::Value>>
{
    if !ctx.is_full() {
        return Err(crate::ApiError::forbidden("audit is owner/admin only"));
    }
    let pool = state.pool().await;
    let per_page = q.per_page.or(q.limit).unwrap_or(100).clamp(1, 500);
    let page = q.page.unwrap_or(1).max(1);
    let offset = (page - 1) * per_page;
    let search = q.search.as_deref().map(str::trim).filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));
    let where_sql = if search.is_some() {
        " WHERE (a.action LIKE ? OR a.target LIKE ? OR a.detail LIKE ?)"
    } else { "" };

    let count_sql = format!("SELECT COUNT(*) FROM audit_log a{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(pat) = &search {
        count_q = count_q.bind(pat).bind(pat).bind(pat);
    }
    let total: i64 = count_q.fetch_one(&pool).await?;

    let list_sql = format!(
        "SELECT a.id AS id, a.admin_id AS admin_id, adm.username AS actor, \
                a.action AS action, a.target AS target, a.detail AS detail, \
                a.created_at AS created_at \
         FROM audit_log a LEFT JOIN admins adm ON adm.id = a.admin_id{where_sql} \
         ORDER BY a.id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&list_sql);
    if let Some(pat) = &search {
        query = query.bind(pat).bind(pat).bind(pat);
    }
    let rows = query.bind(per_page).bind(offset).fetch_all(&pool).await?;
    let items: Vec<_> = rows.iter().map(|r| {
        let detail: String = r.get("detail");
        let target: String = r.get("target");
        serde_json::json!({
            "id": r.get::<i64,_>("id"), "admin_id": r.get::<Option<i64>,_>("admin_id"),
            "actor": r.get::<Option<String>,_>("actor"),
            "type": r.get::<String,_>("action"), "action": r.get::<String,_>("action"),
            "target": target,
            "message": if detail.is_empty() { target.clone() } else { detail.clone() },
            "detail": detail, "created_at": r.get::<i64,_>("created_at"),
        })
    }).collect();
    Ok(Json(serde_json::json!({"items": items, "total": total,
                               "page": page, "per_page": per_page,
                               "generated_at": now()})))
}

// ---------- structured logs API ----------

#[derive(Deserialize, Default)]
pub struct LogsQ {
    pub level: Option<String>,
    pub protocol: Option<String>,
    /// Username filter (exact, case-insensitive); `username` alias.
    pub user: Option<String>,
    pub username: Option<String>,
    pub service: Option<String>,
    pub event: Option<String>,
    pub q: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

/// GET /api/logs — structured log with level/protocol/user/service
/// filters. Owner/admin only (logs can carry usernames/IPs in detail).
pub async fn list_logs(State(state): State<crate::AppState>,
                       Extension(ctx): Extension<crate::auth::AdminCtx>,
                       Query(q): Query<LogsQ>) -> ApiResult<Json<serde_json::Value>>
{
    if !ctx.is_full() {
        return Err(crate::ApiError::forbidden("logs are owner/admin only"));
    }
    let pool = state.pool().await;
    let mut where_sql = String::from(" WHERE 1=1");
    let mut binds: Vec<String> = vec![];
    if let Some(level) = q.level.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !LEVELS.contains(&level.to_ascii_uppercase().as_str())
            && !level.eq_ignore_ascii_case("warning") {
            return Err(crate::ApiError::bad("level must be INFO|WARN|ERROR|CRITICAL"));
        }
        let level = normalize_level(level);
        where_sql.push_str(" AND level=?");
        binds.push(level.to_string());
    }
    if let Some(p) = q.protocol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND protocol=? COLLATE NOCASE");
        binds.push(p.to_ascii_lowercase());
    }
    if let Some(u) = q.user.as_deref().or(q.username.as_deref())
        .map(str::trim).filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND username=? COLLATE NOCASE");
        binds.push(u.to_string());
    }
    if let Some(s) = q.service.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND service=? COLLATE NOCASE");
        binds.push(s.to_string());
    }
    if let Some(ev) = q.event.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND event=?");
        binds.push(ev.to_string());
    }
    if let Some(text) = q.q.as_deref().or(q.search.as_deref())
        .map(str::trim).filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND (message LIKE ? OR detail LIKE ? OR event LIKE ? OR path LIKE ?)");
        let pat = format!("%{text}%");
        binds.extend([pat.clone(), pat.clone(), pat.clone(), pat]);
    }
    let per_page = q.per_page.or(q.limit).unwrap_or(200).clamp(1, 1000);
    let page = q.page.unwrap_or(1).max(1);
    let offset = q.offset.unwrap_or_else(|| (page - 1) * per_page).max(0);

    let count_sql = format!("SELECT COUNT(*) FROM app_logs{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &binds { count_q = count_q.bind(b); }
    let total: i64 = count_q.fetch_one(&pool).await?;

    let sql = format!(
        "SELECT id,created_at,level,service,protocol,username,actor,event,message,\
                detail,request_id,method,path,status,duration_ms \
         FROM app_logs{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&sql);
    for b in &binds { query = query.bind(b); }
    let rows = query.bind(per_page).bind(offset).fetch_all(&pool).await?;
    let items: Vec<_> = rows.iter().map(|r| serde_json::json!({
        "id": r.get::<i64, _>("id"),
        "created_at": r.get::<i64, _>("created_at"),
        "level": r.get::<String, _>("level"),
        "service": r.get::<String, _>("service"),
        "protocol": r.get::<String, _>("protocol"),
        "username": r.get::<String, _>("username"),
        "user": r.get::<String, _>("username"),
        "actor": r.get::<String, _>("actor"),
        "event": r.get::<String, _>("event"),
        "message": r.get::<String, _>("message"),
        "detail": r.get::<String, _>("detail"),
        "request_id": r.get::<String, _>("request_id"),
        "method": r.get::<String, _>("method"),
        "path": r.get::<String, _>("path"),
        "status": r.get::<Option<i64>, _>("status"),
        "duration_ms": r.get::<Option<i64>, _>("duration_ms"),
    })).collect();
    Ok(Json(serde_json::json!({
        "items": items, "total": total, "page": page, "per_page": per_page,
        "levels": LEVELS, "generated_at": now(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_telegram_token_and_secrets() {
        let url = "error sending request for url (https://api.telegram.org/bot123456789:AAEabcdefghijklmnopqrstuvwxyz012345/sendMessage)";
        let out = redact_secrets(url);
        assert!(!out.contains("AAEabcdefghijklmnopqrstuvwxyz"), "{out}");
        assert!(!out.contains("123456789:"), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
        assert_eq!(redact_secrets("token=supersecretvalue&x=1"),
                   "token=[redacted]&x=1");
        assert_eq!(redact_secrets("Authorization: Bearer abcdefghijklmnopqrstuvwxyz"),
                   "Authorization: Bearer [redacted]");
        // Timestamps and short numbers survive.
        assert_eq!(redact_secrets("at 12:30:45 count=42"), "at 12:30:45 count=42");
        assert_eq!(redact_secrets("user alice created"), "user alice created");
    }
    #[test]
    fn redact_path_hides_sub_token() {
        assert_eq!(redact_path("/sub/abcdef0123456789abcdef0123456789"),
                   "/sub/[redacted]");
        assert_eq!(redact_path("/api/users/42"), "/api/users/42");
        assert_eq!(redact_path("/api/users"), "/api/users");
    }
    #[test]
    fn levels_normalize() {
        assert_eq!(normalize_level("warning"), "WARN");
        assert_eq!(normalize_level("critical"), "CRITICAL");
        assert_eq!(normalize_level("bogus"), "INFO");
        assert_eq!(level_for_status(StatusCode::OK), "INFO");
        assert_eq!(level_for_status(StatusCode::FORBIDDEN), "WARN");
        assert_eq!(level_for_status(StatusCode::INTERNAL_SERVER_ERROR), "ERROR");
    }
}
