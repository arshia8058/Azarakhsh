use crate::{audit, begin_immediate, now, random_hex, settings, sha256_hex, telegram, ApiError, ApiResult, AppState};
use argon2::{password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
             Argon2};
use axum::{extract::{Path, Request, State}, http::{header, HeaderMap, StatusCode},
           middleware::Next, response::Response, Json};
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

pub const COOKIE: &str = "vireon_session";
const SESSION_TTL: i64 = 7 * 24 * 3600;
const MAX_LOGIN_FAILURES: usize = 5;
const LOGIN_WINDOW: i64 = 300;

pub const ROLES: [&str; 4] = ["owner", "admin", "operator", "viewer"];
pub fn is_role(r: &str) -> bool { ROLES.contains(&r) }

#[derive(Clone, Debug)]
pub struct AdminCtx {
    pub admin_id: i64,
    pub username: String,
    pub role: String,
    pub quota_volume_bytes: i64,
    pub quota_users: i64,
    pub credit_expires_at: Option<i64>,
}
impl AdminCtx {
    pub fn is_owner(&self) -> bool { self.role == "owner" }
    /// Owner/admin: full panel access (admin minus operator management).
    pub fn is_full(&self) -> bool { self.role == "owner" || self.role == "admin" }
    pub fn is_operator(&self) -> bool { self.role == "operator" }
    pub fn is_viewer(&self) -> bool { self.role == "viewer" }
    pub fn admin_json(&self) -> serde_json::Value {
        json!({"id": self.admin_id, "username": self.username, "role": self.role,
               "quota_volume_bytes": self.quota_volume_bytes,
               "quota_users": self.quota_users,
               "credit_expires_at": self.credit_expires_at})
    }
}

/// Central role gate for protected routes (per-user ownership scoping is
/// enforced again inside the users/subscriptions handlers).
/// - owner: everything. admin: everything except operator management.
/// - operator: dashboard + own users/subscriptions only.
/// - viewer: read-only, and never credentials/settings/backup/audit/operators.
pub fn authorize(role: &str, method: &str, path: &str) -> bool {
    let read = matches!(method, "GET" | "HEAD" | "OPTIONS");
    if path.starts_with("/api/operators") { return role == "owner"; }
    // Self-update replaces the panel binary: owner only, even reads.
    if path.starts_with("/api/update") { return role == "owner"; }
    // Structured logs carry usernames/detail: owner/admin only.
    if path == "/api/logs" { return role == "owner" || role == "admin"; }
    // Session management: owner/admin only (scope checked in handlers).
    if path.starts_with("/api/auth/sessions") || path == "/api/auth/force-logout" {
        return role == "owner" || role == "admin";
    }
    // Maintenance/cleanup/update-check live under settings/version.
    if path == "/api/version" { return role == "owner" || role == "admin"; }
    // Speed test spawns a client core with a real user config and
    // consumes server bandwidth: owner/admin only, even for reads.
    // Sponsor channels carry proxy secrets/adtag: owner/admin only.
    if path.starts_with("/api/sponsor-channels") {
        return role == "owner" || role == "admin";
    }
    if path.starts_with("/api/sudoku-users") {
        return role == "owner" || role == "admin";
    }
    if path.starts_with("/api/speedtest") {
        return role == "owner" || role == "admin";
    }
    // Real core configs (WG server private key, reality keys, every
    // user credential): owner/admin only. Operators/viewers must
    // never receive them, even though other protocol reads are fine.
    if path == "/api/inbounds/config"
        || (path.starts_with("/api/protocols/") && path.ends_with("/server-config")) {
        return role == "owner" || role == "admin";
    }
    match role {
        "owner" => true,
        "admin" => true,
        "operator" => {
            path == "/api/dashboard"
                || path == "/api/users" || path.starts_with("/api/users/")
                || path == "/api/subscriptions" || path.starts_with("/api/subscriptions/")
                // Own users' connections only (scoped in handlers);
                // telemetry token management stays owner/admin.
                || path == "/api/connections" || path.starts_with("/api/connections/")
                || (read && path == "/api/server/resources/history")
                || path.starts_with("/api/auth/")
        }
        "viewer" => {
            if !read { return path == "/api/auth/logout"; }
            // No credential-bearing or sensitive areas.
            if path.starts_with("/api/settings") || path.starts_with("/api/backup")
                || path.starts_with("/api/backups") || path.starts_with("/api/audit")
                || path.starts_with("/api/telegram") || path.starts_with("/api/protocols")
                || path.starts_with("/api/inbounds") || path.starts_with("/api/subscriptions")
                // Connection IPs/devices are sensitive: viewer denied.
                || path.starts_with("/api/connections") || path.contains("/connections")
                || path.starts_with("/api/telemetry") || path == "/api/logs"
                || path.ends_with("/links") || path.contains("/subscription")
                || path == "/api/server/logs" {
                return false;
            }
            true
        }
        _ => false,
    }
}

pub fn hash_password(pw: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string()).map_err(|_| ApiError::internal("hash failed"))
}
pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}
pub fn csrf_for(session_token: &str) -> String {
    sha256_hex(format!("csrf:{session_token}").as_bytes())
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&format!("{name}=")) { return Some(v.to_string()); }
    }
    None
}

/// Client IP for lockout/session records. Behind a reverse proxy the
/// first X-Forwarded-For hop is used — only trustworthy when the proxy
/// sets/overwrites it (docs/SECURITY.md); direct deployments get "".
pub fn client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            let ip = first.trim();
            if !ip.is_empty() && ip.len() <= 64 { return ip.to_string(); }
        }
    }
    headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string()).filter(|v| v.len() <= 64)
        .unwrap_or_default()
}

/// Secure cookie when the request arrived over HTTPS (proxy header)
/// or the operator enabled the panel_https setting.
pub fn wants_secure_cookie(headers: &HeaderMap, panel_https_setting: bool) -> bool {
    panel_https_setting
        || headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok())
            .map(|v| v.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case("https"))
            .unwrap_or(false)
}

async fn secure_cookie(pool: &SqlitePool, headers: &HeaderMap) -> bool {
    let setting = settings::get(pool, "panel_https").await;
    wants_secure_cookie(headers, setting == "1" || setting == "true")
}

async fn create_session(pool: &SqlitePool, admin_id: i64, headers: &HeaderMap)
    -> ApiResult<(String, String)>
{
    let token = random_hex(32);
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok())
        .unwrap_or("").chars().take(256).collect::<String>();
    sqlx::query(
        "INSERT INTO sessions(token_hash,admin_id,created_at,expires_at,ip,user_agent,last_seen_at) \
         VALUES(?,?,?,?,?,?,?)")
        .bind(sha256_hex(token.as_bytes())).bind(admin_id).bind(now())
        .bind(now() + SESSION_TTL).bind(client_ip(headers)).bind(ua).bind(now())
        .execute(pool).await?;
    Ok((token.clone(), csrf_for(&token)))
}

fn session_response(ctx: &AdminCtx, token: &str, csrf: &str, secure: bool) -> Response {
    let mut resp = Json(json!({
        "admin": ctx.admin_json(), "csrf_token": csrf,
    })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE,
        format!("{COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}{}",
                if secure { "; Secure" } else { "" })
            .parse().unwrap());
    resp
}

/// Persistent login-attempt record (Stage 7). Lockout counts failures
/// in the last LOGIN_WINDOW seconds for the same username+IP, so it
/// survives restarts (the old in-memory map did not).
pub async fn record_login_attempt(pool: &SqlitePool, username: &str, ip: &str, success: bool) {
    if let Err(e) = sqlx::query(
        "INSERT INTO login_attempts(username,ip,success,created_at) VALUES(?,?,?,?)")
        .bind(username.to_lowercase()).bind(ip).bind(success as i64).bind(now())
        .execute(pool).await {
        // Lockout accounting must not fail silently.
        tracing::error!(username, "login attempt record failed: {e}");
        audit::log_event(pool, "ERROR", "auth", "", username, "",
            "login_attempt_record_failed",
            &format!("login attempt record failed for {username}: {e}"), ip).await;
    }
}

pub async fn recent_login_failures(pool: &SqlitePool, username: &str, ip: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM login_attempts \
         WHERE username=? AND ip=? AND success=0 AND created_at>?")
        .bind(username.to_lowercase()).bind(ip).bind(now() - LOGIN_WINDOW)
        .fetch_one(pool).await.unwrap_or(0)
}
use axum::response::IntoResponse;

#[derive(Deserialize)]
pub struct Credentials { pub username: String, pub password: String }

pub fn validate_admin_username(username: &str) -> ApiResult<()> {
    let u = username.trim();
    if u.len() < 3 || u.len() > 64 || !u.chars().all(|ch| ch.is_ascii_alphanumeric() || "._-".contains(ch)) {
        return Err(ApiError::bad("invalid username"));
    }
    Ok(())
}
pub const MAX_PASSWORD_LEN: usize = 256;
pub fn validate_admin_password(password: &str) -> ApiResult<()> {
    if password.len() < 8 { return Err(ApiError::bad("password must be at least 8 characters")); }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad("password must be at most 256 characters"));
    }
    Ok(())
}
fn validate_credentials(c: &Credentials) -> ApiResult<()> {
    validate_admin_username(&c.username)?;
    validate_admin_password(&c.password)
}

/// CLI `create-admin` core (installer contract): creates the initial admin
/// only when no admin exists at all. Returns "created" or "exists";
/// an existing admin's password is never reset. The password is only
/// required (and validated) when an admin will actually be created.
pub async fn create_admin_cli(pool: &SqlitePool, username: &str, password: Option<&str>)
    -> ApiResult<&'static str>
{
    validate_admin_username(username)?;
    // BEGIN IMMEDIATE: two concurrent first-admin creations serialize;
    // the loser sees the winner's row and reports "exists" instead of
    // creating a second owner.
    let mut tx = begin_immediate(pool).await?;
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&mut *tx).await?;
    if admins > 0 { return Ok("exists"); }
    let password = password.filter(|p| !p.is_empty())
        .ok_or_else(|| ApiError::bad("VIREON_ADMIN_PASSWORD is not set"))?;
    validate_admin_password(password)?;
    let hash = hash_password(password)?;
    let id = sqlx::query(
        "INSERT INTO admins(username,password_hash,created_at,role,enabled) VALUES(?,?,?,'owner',1)")
        .bind(username.trim()).bind(hash).bind(now())
        .execute(&mut *tx).await?.last_insert_rowid();
    audit::log_on(&mut *tx, Some(id), "auth.create_admin", username.trim(), "").await?;
    tx.commit().await?;
    audit::log_event(pool, "INFO", "auth", "", username.trim(), "",
        "first_admin_created", "first admin created via CLI", "").await;
    Ok("created")
}

pub async fn status(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<serde_json::Value>> {
    let pool = state.pool().await;
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins").fetch_one(&pool).await?;
    let authenticated = resolve_session(&pool, &headers).await.is_some();
    Ok(Json(json!({"setup_required": admins == 0, "setup_needed": admins == 0,
                   "authenticated": authenticated})))
}

/// First-run admin creation — only while no admin exists.
pub async fn setup(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Credentials>) -> ApiResult<Response> {
    validate_credentials(&body)?;
    let pool = state.pool().await;
    let hash = hash_password(&body.password)?;
    // BEGIN IMMEDIATE + re-check inside: concurrent setup requests
    // cannot both create an owner; the loser gets a conflict.
    let mut tx = begin_immediate(&pool).await?;
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&mut *tx).await?;
    if admins > 0 { return Err(ApiError::conflict("admin already exists")); }
    let id = sqlx::query(
        "INSERT INTO admins(username,password_hash,created_at,role,enabled) VALUES(?,?,?,'owner',1)")
        .bind(body.username.trim()).bind(hash).bind(now())
        .execute(&mut *tx).await?.last_insert_rowid();
    audit::log_on(&mut *tx, Some(id), "auth.setup", body.username.trim(), "").await?;
    tx.commit().await?;
    audit::log_event(&pool, "INFO", "auth", "", body.username.trim(), "",
        "first_admin_created", "first admin created via setup", "").await;
    let (token, csrf) = create_session(&pool, id, &headers).await?;
    let ctx = AdminCtx { admin_id: id, username: body.username.trim().to_string(),
        role: "owner".into(), quota_volume_bytes: 0, quota_users: 0, credit_expires_at: None };
    Ok(session_response(&ctx, &token, &csrf, secure_cookie(&pool, &headers).await))
}

pub async fn login(State(state): State<AppState>, headers: HeaderMap,
                   Json(body): Json<Credentials>) -> ApiResult<Response> {
    let pool = state.pool().await;
    let ip = client_ip(&headers);
    let username = body.username.trim().chars().take(128).collect::<String>();
    if recent_login_failures(&pool, &username, &ip).await >= MAX_LOGIN_FAILURES as i64 {
        audit::log(&pool, None, "auth.login_locked", &username, &ip).await;
        audit::log_event(&pool, "WARN", "auth", "", &username, "",
            "login_locked", &format!("login locked for {username}"), &ip).await;
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS,
                                 "too many login attempts, try later"));
    }
    let row = sqlx::query(
        "SELECT id,username,password_hash,role,enabled,quota_volume_bytes,quota_users,credit_expires_at \
         FROM admins WHERE username=? COLLATE NOCASE")
        .bind(&username).fetch_optional(&pool).await?;
    // Oversized passwords are refused before argon2 (hashing DoS);
    // they can never match a stored password (max length enforced).
    let ok = body.password.len() <= MAX_PASSWORD_LEN
        && row.as_ref().map(|r| verify_password(&body.password, &r.get::<String, _>("password_hash")))
            .unwrap_or(false);
    if !ok {
        record_login_attempt(&pool, &username, &ip, false).await;
        audit::log(&pool, None, "auth.login_failed", &username, &ip).await;
        audit::log_event(&pool, "WARN", "auth", "", &username, "",
            "login_failed", &format!("login failed for {username}"), &ip).await;
        if recent_login_failures(&pool, &username, &ip).await >= MAX_LOGIN_FAILURES as i64 {
            telegram::notify_event(&state, "login_failed",
                format!("🔒 ورود ناموفق پیاپی برای {username} — حساب موقتاً قفل شد")).await;
        }
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid username or password"));
    }
    let row = row.unwrap();
    if row.get::<i64, _>("enabled") == 0 {
        record_login_attempt(&pool, &username, &ip, false).await;
        audit::log(&pool, Some(row.get::<i64, _>("id")), "auth.login_disabled",
            &username, &ip).await;
        audit::log_event(&pool, "WARN", "auth", "", &username, "",
            "login_disabled", &format!("disabled account login attempt: {username}"), &ip).await;
        return Err(ApiError::forbidden("account is disabled"));
    }
    record_login_attempt(&pool, &username, &ip, true).await;
    // Successful login clears the failure window for this username+IP.
    let _ = sqlx::query(
        "DELETE FROM login_attempts WHERE username=? AND ip=? AND success=0")
        .bind(username.to_lowercase()).bind(&ip).execute(&pool).await;
    let id: i64 = row.get("id");
    let username: String = row.get("username");
    audit::log(&pool, Some(id), "auth.login", &username, &ip).await;
    audit::log_event(&pool, "INFO", "auth", "", &username, &username,
        "login", &format!("{username} logged in"), &ip).await;
    let (token, csrf) = create_session(&pool, id, &headers).await?;
    let ctx = AdminCtx { admin_id: id, username: username.clone(),
        role: row.get("role"), quota_volume_bytes: row.get("quota_volume_bytes"),
        quota_users: row.get("quota_users"), credit_expires_at: row.get("credit_expires_at") };
    Ok(session_response(&ctx, &token, &csrf, secure_cookie(&pool, &headers).await))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let pool = state.pool().await;
    if let Some(token) = cookie_value(&headers, COOKIE) {
        let _ = sqlx::query("DELETE FROM sessions WHERE token_hash=?")
            .bind(sha256_hex(token.as_bytes())).execute(&pool).await;
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE,
        format!("{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{}",
                if secure_cookie(&pool, &headers).await { "; Secure" } else { "" })
            .parse().unwrap());
    Ok(resp)
}

pub async fn me(axum::Extension(ctx): axum::Extension<AdminCtx>, headers: HeaderMap)
    -> ApiResult<Json<serde_json::Value>>
{
    let csrf = cookie_value(&headers, COOKIE).map(|t| csrf_for(&t)).unwrap_or_default();
    Ok(Json(json!({"admin": ctx.admin_json(), "csrf_token": csrf})))
}

/// GET /api/auth/sessions — owner sees all sessions, admin only own.
pub async fn list_sessions(State(state): State<AppState>,
                           axum::Extension(ctx): axum::Extension<AdminCtx>,
                           headers: HeaderMap) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let current_hash = cookie_value(&headers, COOKIE)
        .map(|t| sha256_hex(t.as_bytes())).unwrap_or_default();
    let rows = if ctx.is_owner() {
        sqlx::query(
            "SELECT s.rowid AS id, s.admin_id AS admin_id, a.username AS username, \
                    a.role AS role, s.created_at AS created_at, s.expires_at AS expires_at, \
                    s.ip AS ip, s.user_agent AS user_agent, s.last_seen_at AS last_seen_at, \
                    s.token_hash AS token_hash \
             FROM sessions s JOIN admins a ON a.id=s.admin_id \
             WHERE s.expires_at>? ORDER BY s.created_at DESC")
            .bind(now()).fetch_all(&pool).await?
    } else {
        sqlx::query(
            "SELECT s.rowid AS id, s.admin_id AS admin_id, a.username AS username, \
                    a.role AS role, s.created_at AS created_at, s.expires_at AS expires_at, \
                    s.ip AS ip, s.user_agent AS user_agent, s.last_seen_at AS last_seen_at, \
                    s.token_hash AS token_hash \
             FROM sessions s JOIN admins a ON a.id=s.admin_id \
             WHERE s.expires_at>? AND s.admin_id=? ORDER BY s.created_at DESC")
            .bind(now()).bind(ctx.admin_id).fetch_all(&pool).await?
    };
    let items: Vec<Value> = rows.iter().map(|r| json!({
        "id": r.get::<i64, _>("id"), "admin_id": r.get::<i64, _>("admin_id"),
        "username": r.get::<String, _>("username"), "role": r.get::<String, _>("role"),
        "created_at": r.get::<i64, _>("created_at"),
        "expires_at": r.get::<i64, _>("expires_at"),
        "ip": r.get::<String, _>("ip"), "user_agent": r.get::<String, _>("user_agent"),
        "last_seen_at": r.get::<Option<i64>, _>("last_seen_at"),
        "current": r.get::<String, _>("token_hash") == current_hash,
    })).collect();
    Ok(Json(json!({"items": items})))
}

/// DELETE /api/auth/sessions/{id} — revoke one session. Owner: any;
/// admin: own only.
pub async fn revoke_session(State(state): State<AppState>,
                            axum::Extension(ctx): axum::Extension<AdminCtx>,
                            Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let owner: Option<i64> = sqlx::query_scalar(
        "SELECT admin_id FROM sessions WHERE rowid=?").bind(id)
        .fetch_optional(&pool).await?;
    let owner = owner.ok_or_else(|| ApiError::not_found("session not found"))?;
    if !ctx.is_owner() && owner != ctx.admin_id {
        return Err(ApiError::forbidden("admins can only revoke their own sessions"));
    }
    sqlx::query("DELETE FROM sessions WHERE rowid=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "auth.session_revoke",
               &owner.to_string(), &format!("session={id}")).await;
    Ok(Json(json!({"ok": true, "revoked_admin_id": owner})))
}

#[derive(Deserialize, Default)]
pub struct ForceLogoutBody { pub admin_id: Option<i64> }

/// POST /api/auth/force-logout — kill all sessions of an account.
/// Owner/admin for themselves; only owner for other accounts.
pub async fn force_logout(State(state): State<AppState>,
                          axum::Extension(ctx): axum::Extension<AdminCtx>,
                          body: Option<Json<ForceLogoutBody>>) -> ApiResult<Json<Value>> {
    let target = body.and_then(|b| b.0.admin_id).unwrap_or(ctx.admin_id);
    if target != ctx.admin_id && !ctx.is_owner() {
        return Err(ApiError::forbidden("only the owner can force-logout other accounts"));
    }
    let pool = state.pool().await;
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins WHERE id=?")
        .bind(target).fetch_one(&pool).await?;
    if exists == 0 { return Err(ApiError::not_found("admin not found")); }
    let n = sqlx::query("DELETE FROM sessions WHERE admin_id=?")
        .bind(target).execute(&pool).await?.rows_affected();
    audit::log(&pool, Some(ctx.admin_id), "auth.force_logout",
               &target.to_string(), &format!("sessions={n}")).await;
    telegram::notify_event(&state, "operator",
        format!("🚪 همه نشست‌های حساب #{target} بسته شد")).await;
    Ok(Json(json!({"ok": true, "admin_id": target, "revoked": n})))
}

pub async fn resolve_session(pool: &SqlitePool, headers: &HeaderMap) -> Option<AdminCtx> {
    let token = cookie_value(headers, COOKIE)?;
    let row = sqlx::query(
        "SELECT a.id AS id, a.username AS username, a.role AS role, \
                a.quota_volume_bytes AS quota_volume_bytes, a.quota_users AS quota_users, \
                a.credit_expires_at AS credit_expires_at \
         FROM sessions s JOIN admins a ON a.id=s.admin_id \
         WHERE s.token_hash=? AND s.expires_at>? AND a.enabled=1")
        .bind(sha256_hex(token.as_bytes())).bind(now())
        .fetch_optional(pool).await.ok()??;
    Some(AdminCtx { admin_id: row.get("id"), username: row.get("username"),
        role: row.get("role"), quota_volume_bytes: row.get("quota_volume_bytes"),
        quota_users: row.get("quota_users"), credit_expires_at: row.get("credit_expires_at") })
}

/// Auth + CSRF middleware for protected routes.
pub async fn require_auth(State(state): State<AppState>, mut req: Request, next: Next)
    -> Result<Response, ApiError>
{
    let pool = state.pool().await;
    let ctx = match resolve_session(&pool, req.headers()).await {
        Some(ctx) => ctx,
        None => {
            // Let the frontend distinguish first-run setup from a plain 401.
            let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
                .fetch_one(&pool).await.unwrap_or(1);
            let mut resp = Json(json!({"error": "unauthorized",
                "setup_needed": admins == 0, "setup_required": admins == 0}))
                .into_response();
            *resp.status_mut() = StatusCode::UNAUTHORIZED;
            return Ok(resp);
        }
    };
    let method = req.method().clone();
    if !authorize(&ctx.role, method.as_str(), req.uri().path()) {
        audit::log_event(&pool, "WARN", "auth", "", &ctx.username, &ctx.username,
            "forbidden", &format!("{} {} forbidden for role {}",
                method, audit::redact_path(req.uri().path()), ctx.role), "").await;
        return Err(ApiError::forbidden("forbidden for your role"));
    }
    if !matches!(method, axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS) {
        let token = cookie_value(req.headers(), COOKIE).unwrap_or_default();
        let provided = req.headers().get("x-csrf-token")
            .and_then(|v| v.to_str().ok()).unwrap_or("");
        if provided.is_empty() || provided != csrf_for(&token) {
            return Err(ApiError::forbidden("missing or invalid CSRF token"));
        }
    }
    let actor = ctx.username.clone();
    req.extensions_mut().insert(ctx);
    let mut resp = next.run(req).await;
    // Internal: consumed+stripped by the request-log middleware.
    if let Ok(v) = actor.parse() {
        resp.headers_mut().insert("x-vireon-actor", v);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn argon2id_roundtrip() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"), "{h}");
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
    }
    #[test]
    fn authorize_matrix() {
        assert!(authorize("owner", "GET", "/api/operators"));
        assert!(!authorize("admin", "GET", "/api/operators"));
        assert!(authorize("admin", "PUT", "/api/settings"));
        assert!(authorize("operator", "POST", "/api/users"));
        assert!(authorize("operator", "GET", "/api/dashboard"));
        assert!(!authorize("operator", "GET", "/api/settings"));
        assert!(!authorize("operator", "GET", "/api/backup"));
        assert!(!authorize("operator", "GET", "/api/audit"));
        assert!(!authorize("operator", "GET", "/api/protocols"));
        assert!(!authorize("operator", "GET", "/api/server"));
        assert!(authorize("viewer", "GET", "/api/users"));
        assert!(authorize("viewer", "GET", "/api/users/3"));
        assert!(!authorize("viewer", "POST", "/api/users"));
        assert!(!authorize("viewer", "DELETE", "/api/users/3"));
        assert!(!authorize("viewer", "GET", "/api/users/3/links"));
        assert!(!authorize("viewer", "GET", "/api/users/3/subscription"));
        assert!(!authorize("viewer", "GET", "/api/settings"));
        assert!(!authorize("viewer", "GET", "/api/backups"));
        assert!(!authorize("viewer", "GET", "/api/audit"));
        assert!(authorize("viewer", "POST", "/api/auth/logout"));
        assert!(!authorize("nobody", "GET", "/api/users"));
        assert!(authorize("operator", "GET", "/api/connections"));
        assert!(authorize("operator", "POST", "/api/connections/3/disconnect"));
        assert!(authorize("operator", "GET", "/api/users/3/connections"));
        assert!(!authorize("operator", "POST", "/api/telemetry/token/rotate"));
        assert!(!authorize("operator", "GET", "/api/telemetry/status"));
        assert!(!authorize("viewer", "GET", "/api/connections"));
        assert!(!authorize("viewer", "GET", "/api/users/3/connections"));
        assert!(!authorize("viewer", "POST", "/api/connections/3/disconnect"));
        assert!(authorize("viewer", "GET", "/api/server/resources/history"));
        assert!(authorize("admin", "POST", "/api/telemetry/token/rotate"));
        assert!(authorize("owner", "GET", "/api/auth/sessions"));
        assert!(authorize("admin", "DELETE", "/api/auth/sessions/3"));
        // Speed test: owner/admin only, reads included.
        assert!(authorize("owner", "POST", "/api/speedtest"));
        assert!(authorize("admin", "GET", "/api/speedtest"));
        assert!(!authorize("operator", "POST", "/api/speedtest"));
        assert!(!authorize("operator", "GET", "/api/speedtest"));
        assert!(!authorize("viewer", "GET", "/api/speedtest"));
        assert!(!authorize("viewer", "POST", "/api/speedtest"));
        assert!(!authorize("operator", "GET", "/api/auth/sessions"));
        assert!(!authorize("viewer", "GET", "/api/auth/sessions"));
        assert!(!authorize("operator", "POST", "/api/auth/force-logout"));
        assert!(!authorize("viewer", "GET", "/api/version"));
        assert!(authorize("owner", "GET", "/api/logs"));
        assert!(authorize("admin", "GET", "/api/logs"));
        assert!(!authorize("operator", "GET", "/api/logs"));
        assert!(!authorize("viewer", "GET", "/api/logs"));
        // Real core configs: owner/admin only.
        assert!(authorize("owner", "GET", "/api/protocols/wireguard/server-config"));
        assert!(authorize("admin", "GET", "/api/inbounds/config"));
        assert!(!authorize("operator", "GET", "/api/protocols/wireguard/server-config"));
        assert!(!authorize("operator", "GET", "/api/inbounds/config"));
        assert!(!authorize("viewer", "GET", "/api/protocols/mtproto/server-config"));
        assert!(!authorize("viewer", "GET", "/api/inbounds/config"));
    }
    #[test]
    fn secure_cookie_and_client_ip() {
        let mut h = HeaderMap::new();
        assert!(!wants_secure_cookie(&h, false));
        assert!(wants_secure_cookie(&h, true));
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(wants_secure_cookie(&h, false));
        h.insert("x-forwarded-for", "203.0.113.9, 10.0.0.1".parse().unwrap());
        assert_eq!(client_ip(&h), "203.0.113.9");
        assert_eq!(client_ip(&HeaderMap::new()), "");
    }
    #[test]
    fn csrf_derivation_stable_and_distinct() {
        assert_eq!(csrf_for("a"), csrf_for("a"));
        assert_ne!(csrf_for("a"), csrf_for("b"));
    }
}
