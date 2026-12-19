use crate::{audit, auth::AdminCtx, now, protocols, random_hex, settings, sha256_hex,
            users, ApiError, ApiResult, AppState};
use axum::{extract::{Path, State}, http::{header, StatusCode}, response::{IntoResponse, Response},
           Extension, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

/// Issue (or rotate) a subscription token. Plain token returned once;
/// only its SHA-256 hash is stored.
pub async fn issue_token(pool: &SqlitePool, user_id: i64) -> ApiResult<String> {
    let token = random_hex(24);
    sqlx::query(
        "INSERT INTO subscriptions(user_id,token_hash,revoked,created_at,rotated_at) VALUES(?,?,0,?,?) \
         ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash, revoked=0, rotated_at=excluded.rotated_at")
        .bind(user_id).bind(sha256_hex(token.as_bytes())).bind(now()).bind(now())
        .execute(pool).await?;
    Ok(token)
}

pub async fn status_json(pool: &SqlitePool, user_id: i64) -> Value {
    let row = sqlx::query("SELECT revoked,created_at,rotated_at FROM subscriptions WHERE user_id=?")
        .bind(user_id).fetch_optional(pool).await.ok().flatten();
    match row {
        Some(r) => json!({"exists": true, "revoked": r.get::<i64,_>("revoked") != 0,
            "created_at": r.get::<i64,_>("created_at"), "rotated_at": r.get::<Option<i64>,_>("rotated_at")}),
        None => json!({"exists": false, "revoked": false}),
    }
}

pub async fn rotate(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    users::fetch_user(&pool, id).await?;
    let token = issue_token(&pool, id).await?;
    audit::log(&pool, Some(ctx.admin_id), "subscription.rotate", &id.to_string(), "").await;
    Ok(Json(json!({"token": token, "url": format!("/sub/{token}"),
                   "subscription_url": format!("/sub/{token}")})))
}

/// GET /api/subscriptions — admin list. Tokens are stored hashed, so no
/// token/url is (or can be) included; rotate returns the new url once.
pub async fn list_subscriptions(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let rows = sqlx::query(
        "SELECT s.id AS id, s.user_id AS user_id, u.username AS user_name, \
                s.revoked AS revoked, s.created_at AS created_at, s.rotated_at AS rotated_at \
         FROM subscriptions s JOIN users u ON u.id = s.user_id ORDER BY s.id")
        .fetch_all(&pool).await?;
    let items: Vec<Value> = rows.iter().map(|r| {
        let revoked = r.get::<i64, _>("revoked") != 0;
        let created: i64 = r.get("created_at");
        let rotated: Option<i64> = r.get("rotated_at");
        json!({
            "id": r.get::<i64, _>("id"),
            "user_id": r.get::<i64, _>("user_id"),
            "user_name": r.get::<String, _>("user_name"),
            "status": if revoked { "revoked" } else { "active" },
            "revoked": revoked,
            "created_at": created,
            "updated_at": rotated.unwrap_or(created),
        })
    }).collect();
    Ok(Json(json!({"items": items})))
}

async fn subscription_user_id(pool: &SqlitePool, sub_id: i64) -> ApiResult<i64> {
    sqlx::query_scalar::<_, i64>("SELECT user_id FROM subscriptions WHERE id=?")
        .bind(sub_id).fetch_optional(pool).await?
        .ok_or_else(|| ApiError::not_found("subscription not found"))
}

/// POST /api/subscriptions/{id}/rotate — by subscription id (frontend alias
/// of the per-user rotate). Returns the new url exactly once.
pub async fn rotate_by_id(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user_id = subscription_user_id(&pool, id).await?;
    let token = issue_token(&pool, user_id).await?;
    audit::log(&pool, Some(ctx.admin_id), "subscription.rotate", &user_id.to_string(), "").await;
    Ok(Json(json!({"id": id, "user_id": user_id, "token": token,
                   "url": format!("/sub/{token}"),
                   "subscription_url": format!("/sub/{token}")})))
}

/// POST /api/subscriptions/{id}/revoke — by subscription id.
pub async fn revoke_by_id(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user_id = subscription_user_id(&pool, id).await?;
    sqlx::query("UPDATE subscriptions SET revoked=1 WHERE id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "subscription.revoke", &user_id.to_string(), "").await;
    Ok(Json(json!({"ok": true, "id": id, "user_id": user_id, "status": "revoked"})))
}

pub async fn revoke(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    users::fetch_user(&pool, id).await?;
    sqlx::query("UPDATE subscriptions SET revoked=1 WHERE user_id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "subscription.revoke", &id.to_string(), "").await;
    Ok(Json(json!({"ok": true})))
}

pub async fn get_status(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    users::fetch_user(&pool, id).await?;
    Ok(Json(status_json(&pool, id).await))
}

async fn wg_server_public(pool: &SqlitePool) -> String {
    let priv_b64 = settings::get(pool, "wg_server_private").await;
    let bytes = B64.decode(&priv_b64).unwrap_or_default();
    if bytes.len() != 32 { return String::new(); }
    let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(bytes.as_slice()).unwrap());
    B64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
}

/// Build all enabled client links for a user from stored credentials + settings.
pub async fn build_links(pool: &SqlitePool, user: &Value) -> ApiResult<Vec<(String, String)>> {
    let map = settings::get_all(pool).await;
    let host = map.get("host").cloned().unwrap_or_else(|| "example.com".into());
    let wg_pub = wg_server_public(pool).await;
    let rows = sqlx::query(
        "SELECT protocol,credential,extra_json FROM user_protocols WHERE user_id=? AND enabled=1")
        .bind(user["id"].as_i64().unwrap_or(0)).fetch_all(pool).await?;
    let username = user["username"].as_str().unwrap_or("user");
    let mut out = vec![];
    // Stable protocol order; globally disabled protocols are excluded.
    for proto in protocols::PROTOCOLS {
        let ps = settings::protocol_settings(&map, proto);
        if !ps.enabled { continue; }
        if let Some(r) = rows.iter().find(|r| r.get::<String, _>("protocol") == proto) {
            let proto_host = if ps.host.is_empty() { host.clone() } else { ps.host.clone() };
            let extra: Value = serde_json::from_str(&r.get::<String, _>("extra_json")).unwrap_or(json!({}));
            let ctx = protocols::LinkCtx { host: &proto_host, port: ps.port,
                name: &format!("{username}-{proto}"), wg_server_public: &wg_pub,
                transport: &ps.transport, security: &ps.security, path: &ps.path };
            if let Ok(link) = protocols::client_link(proto, &r.get::<String, _>("credential"), &extra, &ctx) {
                out.push((proto.to_string(), link));
            }
        }
    }
    Ok(out)
}

async fn user_by_token(pool: &SqlitePool, token: &str) -> ApiResult<Value> {
    if token.len() < 16 || token.len() > 128 {
        return Err(ApiError::not_found("subscription not found"));
    }
    let row = sqlx::query(
        "SELECT u.* FROM subscriptions s JOIN users u ON u.id=s.user_id \
         WHERE s.token_hash=? AND s.revoked=0")
        .bind(sha256_hex(token.as_bytes()))
        .fetch_optional(pool).await?
        .ok_or_else(|| ApiError::not_found("subscription not found"))?;
    Ok(users::row_to_json(&row))
}

fn userinfo_header(user: &Value) -> String {
    format!("upload={}; download={}; total={}; expire={}",
        user["upload_bytes"].as_i64().unwrap_or(0),
        user["download_bytes"].as_i64().unwrap_or(0),
        user["volume_limit_bytes"].as_i64().unwrap_or(0),
        user["expires_at"].as_i64().unwrap_or(0))
}

/// GET /sub/:token — base64 config lines + Subscription-Userinfo header.
pub async fn public_sub(State(state): State<AppState>, Path(token): Path<String>)
    -> Result<Response, ApiError>
{
    let pool = state.pool().await;
    let user = user_by_token(&pool, &token).await?;
    let status = user["status"].as_str().unwrap_or("active");
    if status != "active" {
        let mut resp = (StatusCode::FORBIDDEN,
            format!("subscription {status}")).into_response();
        resp.headers_mut().insert("subscription-userinfo",
            userinfo_header(&user).parse().unwrap());
        return Ok(resp);
    }
    let links = build_links(&pool, &user).await?;
    let body = B64.encode(links.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n"));
    let mut resp = body.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, "text/plain; charset=utf-8".parse().unwrap());
    resp.headers_mut().insert("subscription-userinfo", userinfo_header(&user).parse().unwrap());
    resp.headers_mut().insert("profile-title",
        B64.encode(format!("Vireon-{}", user["username"].as_str().unwrap_or(""))).parse().unwrap());
    Ok(resp)
}

/// GET /api/sub/:token/info — public JSON usage/status info.
pub async fn public_info(State(state): State<AppState>, Path(token): Path<String>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let user = user_by_token(&pool, &token).await?;
    let used = user["used_bytes"].as_i64().unwrap_or(0);
    let total = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    Ok(Json(json!({
        "username": user["username"], "status": user["status"], "enabled": user["enabled"],
        "upload_bytes": user["upload_bytes"], "download_bytes": user["download_bytes"],
        "used_bytes": used, "total_bytes": total,
        "remaining_bytes": if total > 0 { (total - used).max(0) } else { 0 },
        "unlimited": total == 0,
        "expires_at": user["expires_at"],
    })))
}
