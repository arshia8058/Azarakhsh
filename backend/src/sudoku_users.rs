//! Sudoku users: SEPARATE from main panel users (own table, keys,
//! tokens, volume/expiry). Sudoku configs are issued ONLY in formats
//! Sudoku clients actually read — Mihomo/Clash YAML, sing-box JSON
//! (Hiddify/sing-box-extended), and the official sudoku:// link —
//! never in the base64 v2ray subscription (v2rayNG/Xray "sudoku" is
//! an incompatible finalmask). Verified gate still applies: no
//! config leaves until an admin marks Sudoku verified after a real
//! phone test.

use crate::{now, protocols, random_hex, secrets, settings, sha256_hex,
            subformats, ApiError, ApiResult, AppState};
use axum::{extract::{Path, Query, State}, http::{header, HeaderMap, StatusCode},
           response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

#[derive(Deserialize, Default)]
pub struct SudokuUserInput {
    pub name: Option<String>,
    pub volume_limit_bytes: Option<i64>,
    pub expires_at: Option<Option<i64>>,
    pub enabled: Option<bool>,
}

fn validate(name: &str, volume: i64) -> ApiResult<()> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 {
        return Err(ApiError::bad("name required (max 64 chars)"));
    }
    if volume < 0 { return Err(ApiError::bad("volume must not be negative")); }
    Ok(())
}

fn row_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    let token = secrets::decrypt_secret(&r.get::<String, _>("token_encrypted"))
        .unwrap_or_default();
    let expires: Option<i64> = r.get("expires_at");
    let volume: i64 = r.get("volume_limit_bytes");
    let used: i64 = r.get("used_bytes");
    let enabled: i64 = r.get("enabled");
    let status = if enabled == 0 { "disabled" }
        else if expires.map(|e| e > 0 && e <= now()).unwrap_or(false) { "expired" }
        else if volume > 0 && used >= volume { "volume_exceeded" }
        else { "active" };
    json!({
        "id": r.get::<i64, _>("id"), "name": r.get::<String, _>("name"),
        "enabled": enabled != 0, "status": status,
        "volume_limit_bytes": volume, "used_bytes": used,
        "expires_at": expires,
        "subscription_url": if token.is_empty() { Value::Null }
            else { json!(format!("/sudoku-sub/{token}")) },
        "created_at": r.get::<i64, _>("created_at"),
        "updated_at": r.get::<i64, _>("updated_at"),
    })
}

const COLS: &str = "id,name,token_encrypted,volume_limit_bytes,used_bytes,\
                    expires_at,enabled,created_at,updated_at";

pub async fn list(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let rows = sqlx::query(&format!("SELECT {COLS} FROM sudoku_users ORDER BY id"))
        .fetch_all(&pool).await?;
    let map = settings::get_all(&pool).await;
    let ps = settings::protocol_settings(&map, "sudoku");
    Ok(Json(json!({
        "users": rows.iter().map(row_json).collect::<Vec<_>>(),
        "sudoku_enabled": ps.enabled, "sudoku_verified": ps.sudoku_verified,
        "port": ps.port, "httpmask_mode": ps.sudoku_httpmask_mode,
    })))
}

pub async fn create(State(state): State<AppState>,
                    Json(input): Json<SudokuUserInput>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let name = input.name.unwrap_or_default();
    let volume = input.volume_limit_bytes.unwrap_or(0);
    validate(&name, volume)?;
    let (master_private, _, _) = protocols::ensure_sudoku_master(&pool).await
        .map_err(ApiError::internal)?;
    let split = protocols::sudoku_derive_split_key(&master_private)
        .map_err(ApiError::internal)?;
    let token = random_hex(24);
    let at = now();
    let id = sqlx::query(
        "INSERT INTO sudoku_users(name,key_encrypted,token_hash,token_encrypted,\
         volume_limit_bytes,expires_at,enabled,created_at,updated_at) \
         VALUES(?,?,?,?,?,?,?,?,?)")
        .bind(name.trim())
        .bind(secrets::encrypt_secret(&split).map_err(ApiError::internal)?)
        .bind(sha256_hex(token.as_bytes()))
        .bind(secrets::encrypt_secret(&token).map_err(ApiError::internal)?)
        .bind(volume)
        .bind(input.expires_at.flatten())
        .bind(if input.enabled.unwrap_or(true) { 1 } else { 0 })
        .bind(at).bind(at)
        .execute(&pool).await?.last_insert_rowid();
    let row = sqlx::query(&format!("SELECT {COLS} FROM sudoku_users WHERE id=?"))
        .bind(id).fetch_one(&pool).await?;
    Ok(Json(row_json(&row)))
}

pub async fn update(State(state): State<AppState>, Path(id): Path<i64>,
                    Json(input): Json<SudokuUserInput>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let cur = sqlx::query(&format!("SELECT {COLS} FROM sudoku_users WHERE id=?"))
        .bind(id).fetch_optional(&pool).await?
        .ok_or_else(|| ApiError::not_found("sudoku user not found"))?;
    let name = input.name.unwrap_or_else(|| cur.get("name"));
    let volume = input.volume_limit_bytes
        .unwrap_or_else(|| cur.get("volume_limit_bytes"));
    validate(&name, volume)?;
    let expires: Option<i64> = match input.expires_at {
        Some(v) => v, None => cur.get("expires_at"),
    };
    let enabled = input.enabled
        .unwrap_or_else(|| cur.get::<i64, _>("enabled") != 0);
    sqlx::query("UPDATE sudoku_users SET name=?,volume_limit_bytes=?,expires_at=?,\
                 enabled=?,updated_at=? WHERE id=?")
        .bind(name.trim()).bind(volume).bind(expires)
        .bind(if enabled { 1 } else { 0 }).bind(now()).bind(id)
        .execute(&pool).await?;
    let row = sqlx::query(&format!("SELECT {COLS} FROM sudoku_users WHERE id=?"))
        .bind(id).fetch_one(&pool).await?;
    Ok(Json(row_json(&row)))
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let done = sqlx::query("DELETE FROM sudoku_users WHERE id=?")
        .bind(id).execute(&pool).await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("sudoku user not found"));
    }
    Ok(Json(json!({"deleted": true})))
}

pub async fn rotate_token(State(state): State<AppState>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let token = random_hex(24);
    let done = sqlx::query(
        "UPDATE sudoku_users SET token_hash=?,token_encrypted=?,updated_at=? WHERE id=?")
        .bind(sha256_hex(token.as_bytes()))
        .bind(secrets::encrypt_secret(&token).map_err(ApiError::internal)?)
        .bind(now()).bind(id).execute(&pool).await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("sudoku user not found"));
    }
    Ok(Json(json!({"subscription_url": format!("/sudoku-sub/{token}")})))
}

/// Active separate Sudoku users for the sidecar whitelist.
pub async fn active_server_users(pool: &SqlitePool)
    -> ApiResult<Vec<protocols::ServerUser>>
{
    let at = now();
    let rows = sqlx::query(
        "SELECT name,key_encrypted FROM sudoku_users WHERE enabled=1 \
         AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
         AND (volume_limit_bytes=0 OR used_bytes<volume_limit_bytes) ORDER BY id")
        .bind(at).fetch_all(pool).await?;
    let mut out = Vec::new();
    for r in &rows {
        let name: String = r.get("name");
        let credential = secrets::decrypt_secret(&r.get::<String, _>("key_encrypted"))
            .map_err(|e| ApiError::internal(format!("sudoku user {name}: {e}")))?;
        out.push(protocols::ServerUser {
            username: format!("sudoku:{name}"), credential, extra: json!({}) });
    }
    Ok(out)
}

#[derive(Deserialize, Default)]
pub struct SubQuery { pub format: Option<String> }

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// GET /sudoku-sub/{token}[?format=clash|singbox|link]
/// Dedicated Sudoku subscription: HTML page with import buttons ONLY
/// for clients that support Sudoku, or the raw Clash YAML / sing-box
/// JSON / official sudoku:// link. No base64 v2ray format exists here.
pub async fn public_sub(State(state): State<AppState>, Path(token): Path<String>,
                        Query(q): Query<SubQuery>, headers: HeaderMap)
    -> Result<Response, ApiError>
{
    let pool = state.pool().await;
    let row = sqlx::query(&format!(
        "SELECT {COLS},key_encrypted FROM sudoku_users WHERE token_hash=?"))
        .bind(sha256_hex(token.as_bytes()))
        .fetch_optional(&pool).await?
        .ok_or_else(|| ApiError::not_found("subscription not found"))?;
    let user = row_json(&row);
    let map = settings::get_all(&pool).await;
    let ps = settings::protocol_settings(&map, "sudoku");
    // Verified gate + enabled + account status: no config otherwise.
    if !ps.enabled || !ps.sudoku_verified || user["status"] != "active" {
        let mut resp = (StatusCode::FORBIDDEN,
            "sudoku subscription unavailable").into_response();
        resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        return Ok(resp);
    }
    let host = if !ps.host.is_empty() { ps.host.clone() }
        else if !crate::inbounds::front_domain().is_empty() {
            crate::inbounds::front_domain()
        } else { map.get("host").cloned().unwrap_or_default() };
    let key = secrets::decrypt_secret(&row.get::<String, _>("key_encrypted"))
        .map_err(|e| ApiError::internal(format!("sudoku key: {e}")))?;
    let name = format!("AZARAKHSH Sudoku · {}", user["name"].as_str().unwrap_or(""));
    let link = protocols::sudoku_link(&key, &host, ps.port, &name,
        &ps.sudoku_httpmask_mode).map_err(ApiError::internal)?;
    let proxies = subformats::parse_links(&[("sudoku".into(), link.clone())]);
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (body, ctype) = match q.format.as_deref() {
        Some("clash") => (subformats::clash_yaml(&proxies),
                          "text/yaml; charset=utf-8"),
        Some("singbox") | Some("sing-box") => (
            serde_json::to_string(&subformats::singbox_json(&proxies))
                .unwrap_or_default(), "application/json; charset=utf-8"),
        Some("link") => (link.clone(), "text/plain; charset=utf-8"),
        _ if accept.contains("text/html") => (
            render_page(&user, &token, &link), "text/html; charset=utf-8"),
        // Default for clients fetching the URL: Clash YAML (CMFA and
        // other Mihomo clients import subscription URLs directly).
        _ => (subformats::clash_yaml(&proxies), "text/yaml; charset=utf-8"),
    };
    let mut resp = body.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, ctype.parse().unwrap());
    resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    let volume = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    let used = user["used_bytes"].as_i64().unwrap_or(0);
    let expire = user["expires_at"].as_i64().unwrap_or(0);
    if let Ok(v) = format!("upload=0; download={used}; total={volume}; expire={expire}")
        .parse() {
        resp.headers_mut().insert("subscription-userinfo", v);
    }
    Ok(resp)
}

fn render_page(user: &Value, token: &str, link: &str) -> String {
    let name = html_escape(user["name"].as_str().unwrap_or(""));
    // Import buttons ONLY for Sudoku-capable clients. FlClash is
    // listed as unconfirmed (core switched to Concord in 0.9.6,
    // Sudoku not in its listed protocols; older mihomo builds may
    // work via Clash YAML — needs a real test, not guaranteed).
    format!(r##"<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AZARAKHSH Sudoku · {name}</title>
<style>body{{font-family:system-ui,sans-serif;background:#05070c;color:#f5f0e6;margin:0;padding:20px}}
.card{{max-width:560px;margin:auto;background:#10141f;border:1px solid #2a3040;border-radius:18px;padding:20px}}
a.btn,button{{display:block;width:100%;box-sizing:border-box;margin:8px 0;padding:12px;border-radius:12px;
background:#ffb224;color:#111;font-weight:700;text-align:center;text-decoration:none;border:0;font-size:15px}}
a.ghost{{background:#1a2030;color:#f5f0e6}}code{{word-break:break-all;font-size:11px;color:#9aa3b5}}
.muted{{color:#9aa3b5;font-size:13px;line-height:1.8}}</style></head><body>
<div class="card"><h2>⚡ Sudoku · {name}</h2>
<p class="muted">این اشتراک فقط Sudoku است و فقط در برنامه‌های زیر کار می‌کند؛
در v2rayNG و Xray کار نمی‌کند.</p>
<a class="btn" id="cmfa" href="#">افزودن به ClashMetaForAndroid</a>
<a class="btn" id="hiddify" href="#">افزودن به Hiddify</a>
<a class="btn ghost" href="{link}">افزودن با لینک Sudoku (Sudodroid / ZedSecure / Anywhere / دسکتاپ)</a>
<button onclick="navigator.clipboard.writeText(document.getElementById('lnk').textContent)">کپی لینک Sudoku</button>
<code id="lnk">{link}</code>
<p class="muted">FlClash: تأیید نشده — از نسخه 0.9.6 هسته‌اش عوض شده و Sudoku در
فهرست پروتکل‌هایش نیست؛ نسخه‌های قدیمی‌تر شاید با Clash YAML کار کنند. نیاز به تست واقعی دارد.</p>
</div><script>
var base=location.origin+'/sudoku-sub/{token}';
var enc=encodeURIComponent;
document.getElementById('cmfa').href='clashmeta://install-config?url='+enc(base+'?format=clash')+'&name='+enc('AZARAKHSH Sudoku');
document.getElementById('hiddify').href='hiddify://import/'+enc(base+'?format=singbox')+'#AZARAKHSH-Sudoku';
</script></body></html>"##)
}
