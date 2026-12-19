use crate::{audit, now, random_hex, sha256_hex, ApiError, ApiResult, AppState};
use argon2::{password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
             Argon2};
use axum::{extract::{Request, State}, http::{header, HeaderMap, StatusCode},
           middleware::Next, response::Response, Json};
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::json;
use sqlx::{Row, SqlitePool};

pub const COOKIE: &str = "vireon_session";
const SESSION_TTL: i64 = 7 * 24 * 3600;
const MAX_LOGIN_FAILURES: usize = 5;
const LOGIN_WINDOW: i64 = 300;

#[derive(Clone, Debug)]
pub struct AdminCtx { pub admin_id: i64, pub username: String }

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

async fn create_session(pool: &SqlitePool, admin_id: i64) -> ApiResult<(String, String)> {
    let token = random_hex(32);
    sqlx::query("INSERT INTO sessions(token_hash,admin_id,created_at,expires_at) VALUES(?,?,?,?)")
        .bind(sha256_hex(token.as_bytes())).bind(admin_id).bind(now()).bind(now() + SESSION_TTL)
        .execute(pool).await?;
    Ok((token.clone(), csrf_for(&token)))
}

fn session_response(admin_id: i64, username: &str, token: &str, csrf: &str) -> Response {
    let mut resp = Json(json!({
        "admin": {"id": admin_id, "username": username}, "csrf_token": csrf,
    })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE,
        format!("{COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}")
            .parse().unwrap());
    resp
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
pub fn validate_admin_password(password: &str) -> ApiResult<()> {
    if password.len() < 8 { return Err(ApiError::bad("password must be at least 8 characters")); }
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
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins").fetch_one(pool).await?;
    if admins > 0 { return Ok("exists"); }
    let password = password.filter(|p| !p.is_empty())
        .ok_or_else(|| ApiError::bad("VIREON_ADMIN_PASSWORD is not set"))?;
    validate_admin_password(password)?;
    let hash = hash_password(password)?;
    let id = sqlx::query("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)")
        .bind(username.trim()).bind(hash).bind(now())
        .execute(pool).await?.last_insert_rowid();
    audit::log(pool, Some(id), "auth.create_admin", username.trim(), "").await;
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
pub async fn setup(State(state): State<AppState>, Json(body): Json<Credentials>) -> ApiResult<Response> {
    validate_credentials(&body)?;
    let pool = state.pool().await;
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins").fetch_one(&pool).await?;
    if admins > 0 { return Err(ApiError::conflict("admin already exists")); }
    let hash = hash_password(&body.password)?;
    let id = sqlx::query("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)")
        .bind(body.username.trim()).bind(hash).bind(now())
        .execute(&pool).await?.last_insert_rowid();
    audit::log(&pool, Some(id), "auth.setup", body.username.trim(), "").await;
    let (token, csrf) = create_session(&pool, id).await?;
    Ok(session_response(id, body.username.trim(), &token, &csrf))
}

pub async fn login(State(state): State<AppState>, Json(body): Json<Credentials>) -> ApiResult<Response> {
    let pool = state.pool().await;
    let key = body.username.trim().to_lowercase();
    {
        let mut failures = state.login_failures.lock().await;
        let list = failures.entry(key.clone()).or_default();
        list.retain(|t| now() - t < LOGIN_WINDOW);
        if list.len() >= MAX_LOGIN_FAILURES {
            return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many login attempts, try later"));
        }
    }
    let row = sqlx::query("SELECT id,password_hash FROM admins WHERE username=?")
        .bind(body.username.trim()).fetch_optional(&pool).await?;
    let ok = row.as_ref().map(|r| verify_password(&body.password, &r.get::<String, _>("password_hash")))
        .unwrap_or(false);
    if !ok {
        state.login_failures.lock().await.entry(key).or_default().push(now());
        audit::log(&pool, None, "auth.login_failed", body.username.trim(), "").await;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid username or password"));
    }
    state.login_failures.lock().await.remove(&key);
    let id: i64 = row.unwrap().get("id");
    audit::log(&pool, Some(id), "auth.login", body.username.trim(), "").await;
    let (token, csrf) = create_session(&pool, id).await?;
    Ok(session_response(id, body.username.trim(), &token, &csrf))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let pool = state.pool().await;
    if let Some(token) = cookie_value(&headers, COOKIE) {
        let _ = sqlx::query("DELETE FROM sessions WHERE token_hash=?")
            .bind(sha256_hex(token.as_bytes())).execute(&pool).await;
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE,
        format!("{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0").parse().unwrap());
    Ok(resp)
}

pub async fn me(axum::Extension(ctx): axum::Extension<AdminCtx>, headers: HeaderMap)
    -> ApiResult<Json<serde_json::Value>>
{
    let csrf = cookie_value(&headers, COOKIE).map(|t| csrf_for(&t)).unwrap_or_default();
    Ok(Json(json!({"admin": {"id": ctx.admin_id, "username": ctx.username}, "csrf_token": csrf})))
}

pub async fn resolve_session(pool: &SqlitePool, headers: &HeaderMap) -> Option<AdminCtx> {
    let token = cookie_value(headers, COOKIE)?;
    let row = sqlx::query(
        "SELECT a.id AS id, a.username AS username FROM sessions s JOIN admins a ON a.id=s.admin_id \
         WHERE s.token_hash=? AND s.expires_at>?")
        .bind(sha256_hex(token.as_bytes())).bind(now())
        .fetch_optional(pool).await.ok()??;
    Some(AdminCtx { admin_id: row.get("id"), username: row.get("username") })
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
    if !matches!(method, axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS) {
        let token = cookie_value(req.headers(), COOKIE).unwrap_or_default();
        let provided = req.headers().get("x-csrf-token")
            .and_then(|v| v.to_str().ok()).unwrap_or("");
        if provided.is_empty() || provided != csrf_for(&token) {
            return Err(ApiError::forbidden("missing or invalid CSRF token"));
        }
    }
    req.extensions_mut().insert(ctx);
    Ok(next.run(req).await)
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
    fn csrf_derivation_stable_and_distinct() {
        assert_eq!(csrf_for("a"), csrf_for("a"));
        assert_ne!(csrf_for("a"), csrf_for("b"));
    }
}
