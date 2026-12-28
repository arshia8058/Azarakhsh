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

fn qr_svg(link: &str) -> String {
    use qrcode::render::svg;
    match qrcode::QrCode::new(link.as_bytes()) {
        Ok(code) => code.render::<svg::Color>().min_dimensions(180,180)
            .dark_color(svg::Color("#080711")).light_color(svg::Color("#ffffff")).build(),
        Err(_) => String::new(),
    }
}
fn fmt_bytes(n:i64)->String{const U:[&str;5]=["B","KB","MB","GB","TB"];let mut v=n.max(0) as f64;let mut i=0;while v>=1024.0&&i<4{v/=1024.0;i+=1}if i==0{format!("{} B",n.max(0))}else{format!("{v:.2} {}",U[i])}}
fn fmt_date(e:Option<i64>)->String{match e{Some(v) if v>0=>crate::dashboard::date_string(v),_=>"بدون انقضا".into()}}

/// GET /sudoku-sub/{token}[?format=clash|singbox|link|html]
/// Browsers always get the full storm-design page (even when Sudoku is
/// disabled/unverified or the account is inactive, with the Persian
/// reason); clients keep raw clash/singbox/link formats unchanged.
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
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let wants_html = crate::subscriptions::wants_html(Some(accept), q.format.as_deref());
    let reason: Option<&str> = if !ps.enabled {
        Some("سرویس Sudoku هنوز فعال نشده است؛ مدیر پنل باید آن را روشن کند.")
    } else if !ps.sudoku_verified {
        Some("Sudoku هنوز روی گوشی تست و تأیید نشده است؛ تا تأیید نهایی، کانفیگ صادر نمی‌شود.")
    } else if user["status"] == "expired" {
        Some("اشتراک Sudoku شما منقضی شده است. برای تمدید با پشتیبانی در تماس باشید.")
    } else if user["status"] == "volume_exceeded" {
        Some("حجم اشتراک Sudoku شما تمام شده است. برای افزایش حجم با پشتیبانی در تماس باشید.")
    } else if user["status"] != "active" {
        Some("حساب Sudoku شما غیرفعال است. برای فعال‌سازی با پشتیبانی در تماس باشید.")
    } else { None };
    if let Some(reason) = reason {
        if wants_html {
            let mut resp = render_page(&user, &token, None, Some(reason)).into_response();
            resp.headers_mut().insert(header::CONTENT_TYPE, "text/html; charset=utf-8".parse().unwrap());
            resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            return Ok(resp);
        }
        let mut resp = (StatusCode::FORBIDDEN, "sudoku subscription unavailable").into_response();
        resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        return Ok(resp);
    }
    // Direct TCP sidecar: host IP / own domain, never the
    // go.altare proxy domain (same rule as main subscription).
    let host = protocols::direct_endpoint_host(
        &ps.host, map.get("host").map(|s| s.as_str()).unwrap_or(""),
        &crate::inbounds::effective_front_domain_from_map(&map),
        map.get("entry_public_ip").map(|s| s.as_str()).unwrap_or(""));
    let key = secrets::decrypt_secret(&row.get::<String, _>("key_encrypted"))
        .map_err(|e| ApiError::internal(format!("sudoku key: {e}")))?;
    let name = format!("AZARAKHSH Sudoku · {}", user["name"].as_str().unwrap_or(""));
    let link = protocols::sudoku_link(&key, &host, ps.port, &name,
        &ps.sudoku_httpmask_mode, ps.sudoku_packed_downlink)
        .map_err(ApiError::internal)?;
    let proxies = subformats::parse_links(&[("sudoku".into(), link.clone())]);
    let (body, ctype) = match q.format.as_deref() {
        Some("clash") => (subformats::clash_yaml(&proxies), "text/yaml; charset=utf-8"),
        Some("singbox") | Some("sing-box") => (
            serde_json::to_string(&subformats::singbox_json(&proxies)).unwrap_or_default(),
            "application/json; charset=utf-8"),
        Some("link") => (link.clone(), "text/plain; charset=utf-8"),
        _ if wants_html => (render_page(&user, &token, Some(&link), None), "text/html; charset=utf-8"),
        _ => (subformats::clash_yaml(&proxies), "text/yaml; charset=utf-8"),
    };
    let mut resp = body.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, ctype.parse().unwrap());
    resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    let volume = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    let used = user["used_bytes"].as_i64().unwrap_or(0);
    let expire = user["expires_at"].as_i64().unwrap_or(0);
    if let Ok(v) = format!("upload=0; download={used}; total={volume}; expire={expire}").parse() {
        resp.headers_mut().insert("subscription-userinfo", v);
    }
    Ok(resp)
}

fn render_page(user: &Value, token: &str, link: Option<&str>, reason: Option<&str>) -> String {
    let name = html_escape(user["name"].as_str().unwrap_or(""));
    let status = user["status"].as_str().unwrap_or("active");
    let (status_fa, status_cls) = if reason.is_some() && status == "active" {
        ("در انتظار فعال‌سازی", "bad")
    } else { match status {
        "active" => ("فعال", "ok"), "expired" => ("منقضی", "bad"),
        "volume_exceeded" => ("اتمام حجم", "bad"), _ => ("غیرفعال", "bad"),
    }};
    let used = user["used_bytes"].as_i64().unwrap_or(0);
    let total = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    let unlimited = total == 0;
    let remaining = if unlimited { 0 } else { (total - used).max(0) };
    let percent = if unlimited { 0.0 } else { (used as f64 / total as f64 * 100.0).clamp(0.0, 100.0) };
    let total_s = if unlimited { "نامحدود".into() } else { fmt_bytes(total) };
    let remaining_s = if unlimited { "نامحدود".into() } else { fmt_bytes(remaining) };
    let expires = user["expires_at"].as_i64();
    let days_s = expires.filter(|e| *e > 0)
        .map(|e| (((e - now()).max(0) as f64 / 86_400.0).ceil() as i64).to_string())
        .unwrap_or_else(|| "—".into());
    let reason_block = reason.map(|r| format!(
        "<div class=\"notice\">{}</div>", html_escape(r))).unwrap_or_default();
    // Add-to-app only for Sudoku-capable clients; FlClash unconfirmed.
    let apps_block = if link.is_some() { r#"<div class="card"><h2>ورود خودکار به برنامه</h2>
<p class="muted" style="margin:0 0 12px">این اشتراک فقط Sudoku است و فقط در برنامه‌های زیر کار می‌کند؛ در v2rayNG و Xray کار نمی‌کند. اگه برنامه باز نشد، «کپی لینک اشتراک» رو بزن و دستی واردش کن.</p>
<div class="apps">
<button type="button" class="app" onclick="importApp('cmfa',this)">Clash Meta<span>اندروید · CMFA</span></button>
<button type="button" class="app" onclick="importApp('hiddify',this)">Hiddify<span>همه دستگاه‌ها</span></button>
<button type="button" class="app" onclick="importApp('link',this)">Sudodroid<span>اندروید · رسمی Sudoku</span></button>
<button type="button" class="app" onclick="importApp('link',this)">ZedSecure<span>اندروید</span></button>
<button type="button" class="app" onclick="importApp('link',this)">Anywhere Proxy<span>آیفون</span></button>
<button type="button" class="app" onclick="importApp('link',this)">Sudoku Desktop<span>ویندوز · مک · لینوکس</span></button>
</div>
<p class="muted" style="margin:12px 0 0">FlClash: تأیید نشده — از نسخه 0.9.6 هسته‌اش عوض شده و Sudoku در فهرست پروتکل‌هایش نیست؛ نسخه‌های قدیمی‌تر شاید با Clash YAML کار کنند. نیاز به تست واقعی دارد.</p>
</div>"#.to_string() } else { String::new() };
    let cfg_block = match link {
        Some(l) => {
            let qr = qr_svg(l);
            let qr_block = if qr.is_empty() { String::new() } else {
                format!("<button type=\"button\" class=\"ghost\" onclick=\"toggleQr()\">QR</button><div class=\"qr\" id=\"qr\" hidden>{qr}</div>") };
            format!(r#"<div class="card"><h2>کانفیگ Sudoku</h2><div class="cfg">
<div class="cfg-head"><span class="cfg-name">AZARAKHSH Sudoku</span><span class="muted" dir="ltr">sudoku</span></div>
<textarea class="cfg-link" dir="ltr" readonly rows="2" id="cfg">{}</textarea>
<div class="cfg-actions"><button type="button" class="copy" onclick="copyCfg(this)">کپی کانفیگ</button>{qr_block}</div>
</div></div>"#, html_escape(l))
        }
        None => String::new(),
    };
    let sub_qr = qr_svg(&format!("/sudoku-sub/{token}"));
    let sub_qr_block = if sub_qr.is_empty() { String::new() } else {
        format!("<button type=\"button\" class=\"ghost\" onclick=\"toggleSubQr()\">QR لینک اشتراک</button><div class=\"qr\" id=\"qr-sub\" hidden>{sub_qr}</div>") };
    format!(r#"<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>AZARAKHSH Sudoku — اشتراک {name}</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 64 64%27%3E%3Crect width=%2764%27 height=%2764%27 rx=%2716%27 fill=%27%2305070C%27/%3E%3Cpath d=%27M39 4L16 39h12l-3 21 25-35H37z%27 fill=%27%23FFB224%27 stroke=%27%23FFB224%27 stroke-width=%273%27 stroke-linejoin=%27round%27/%3E%3C/svg%3E">
<style>
*{{box-sizing:border-box}}
body{{margin:0;color:#F4F7FC;min-height:100dvh;font-family:"Vazirmatn Variable",Vazirmatn,Tahoma,system-ui,-apple-system,"Segoe UI",sans-serif;padding:22px 14px 30px;background-color:#05070C;background-image:radial-gradient(760px 380px at 85% -8%,rgba(56,189,248,.16),transparent 62%),radial-gradient(640px 420px at 8% 108%,rgba(255,178,36,.12),transparent 60%),repeating-linear-gradient(115deg,rgba(125,211,252,.035) 0 1px,transparent 1px 16px),linear-gradient(180deg,#0A1120 0%,#05070C 46%,#030408 100%);background-attachment:fixed}}
::selection{{background:rgba(255,178,36,.4)}}
.wrap{{max-width:560px;margin:0 auto}}
.brand{{display:flex;align-items:center;gap:12px;margin-bottom:16px}}
.brand-name{{font-weight:800;font-size:21px;letter-spacing:.14em}}
.brand-sub{{color:#A3B1C6;font-size:13px}}
.card{{position:relative;background:linear-gradient(160deg,rgba(125,211,252,.06),transparent 45%),#0C101B;border:1px solid #26334C;padding:22px;margin-bottom:14px;clip-path:polygon(0 0,calc(100% - 20px) 0,100% 20px,100% 100%,20px 100%,0 calc(100% - 20px));box-shadow:0 14px 34px rgba(0,0,0,.45)}}
.card::before{{content:"";position:absolute;top:0;inset-inline-start:20px;width:38px;height:2px;background:linear-gradient(-90deg,#FFB224,rgba(255,178,36,0));transform:skewX(-32deg)}}
h1{{font-size:24px;margin:0 0 4px}}.muted{{color:#A3B1C6;font-size:13px;line-height:1.9}}
.badge{{display:inline-block;padding:3px 14px;font-size:13px;font-weight:800;clip-path:polygon(0 0,calc(100% - 8px) 0,100% 8px,100% 100%,8px 100%,0 calc(100% - 8px))}}
.ok{{background:rgba(52,211,153,.16);color:#34D399;border:1px solid rgba(52,211,153,.4)}}
.bad{{background:rgba(255,80,80,.13);color:#ff8a8a;border:1px solid rgba(255,80,80,.4)}}
.notice{{margin-top:14px;background:rgba(255,138,61,.1);border:1px solid rgba(255,138,61,.45);color:#FFCF9E;padding:12px 14px;line-height:1.9;font-size:14px;clip-path:polygon(0 0,calc(100% - 12px) 0,100% 12px,100% 100%,12px 100%,0 calc(100% - 12px))}}
.bar{{height:12px;background:#070B13;border:1px solid #17202F;overflow:hidden;margin:14px 0 6px;clip-path:polygon(0 0,calc(100% - 7px) 0,100% 7px,100% 100%,7px 100%,0 calc(100% - 7px))}}
.fill{{height:100%;width:{percent:.1}%;background:linear-gradient(90deg,#FF8A1E,#FFB224 55%,#FFE9B0);box-shadow:0 0 16px rgba(255,178,36,.55)}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
.kv{{background:linear-gradient(180deg,#121826,#0A0F1A);border:1px solid #17202F;padding:12px 14px;clip-path:polygon(0 0,calc(100% - 12px) 0,100% 12px,100% 100%,12px 100%,0 calc(100% - 12px))}}
.kv .k{{color:#A3B1C6;font-size:12px;margin-bottom:4px}}.kv .v{{font-weight:800;font-size:16px}}
button{{width:100%;padding:14px;border:none;color:#05070C;background:linear-gradient(120deg,#FFE9B0,#FFB224 45%,#FF8A1E);font-size:16px;font-weight:800;cursor:pointer;font-family:inherit;clip-path:polygon(0 0,calc(100% - 10px) 0,100% 10px,100% 100%,10px 100%,0 calc(100% - 10px));box-shadow:0 0 24px rgba(255,178,36,.25);-webkit-tap-highlight-color:transparent}}
button:hover{{filter:brightness(1.07)}}button:active{{transform:scale(.985)}}
button:focus-visible,textarea:focus-visible{{outline:2px solid #38BDF8;outline-offset:2px}}
h2{{font-size:16px;margin:0 0 12px;font-weight:800}}
h2::before{{content:"";display:inline-block;width:3px;height:16px;margin-inline-end:9px;vertical-align:-2px;background:linear-gradient(180deg,#FFB224,#38BDF8);clip-path:polygon(0 0,100% 0,100% 65%,0 100%)}}
.cfg{{background:linear-gradient(180deg,#121826,#0A0F1A);border:1px solid #26334C;padding:14px;clip-path:polygon(0 0,calc(100% - 16px) 0,100% 16px,100% 100%,16px 100%,0 calc(100% - 16px))}}
.cfg-head{{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px}}
.cfg-name{{font-weight:800}}.cfg-head .muted{{color:#7DD3FC;font-weight:700}}
.cfg-link{{width:100%;background:#05070C;color:#FFCF6B;border:1px solid #17202F;padding:10px;font-size:12px;resize:none;word-break:break-all;font-family:ui-monospace,monospace;clip-path:polygon(0 0,calc(100% - 9px) 0,100% 9px,100% 100%,9px 100%,0 calc(100% - 9px))}}
.cfg-actions{{display:flex;gap:8px;margin-top:10px}}
.cfg-actions .copy{{flex:1;padding:12px;font-size:15px}}
.ghost{{background:rgba(56,189,248,.08)!important;color:#7DD3FC!important;border:1px solid rgba(56,189,248,.4)!important;box-shadow:none!important}}
.cfg-actions .ghost{{width:auto;padding:12px 18px;font-size:15px}}
.qr{{margin-top:12px;background:#fff;padding:12px;text-align:center;clip-path:polygon(0 0,calc(100% - 16px) 0,100% 16px,100% 100%,16px 100%,0 calc(100% - 16px))}}
.qr svg{{max-width:200px;height:auto}}
.actions{{display:grid;gap:10px;margin-bottom:14px}}
.apps{{display:grid;grid-template-columns:1fr 1fr;gap:10px}}
.app{{background:linear-gradient(180deg,#121826,#0A0F1A);color:#F4F7FC;border:1px solid #26334C;padding:14px 10px;box-shadow:none;display:flex;flex-direction:column;gap:3px;align-items:center}}
.app:hover{{border-color:rgba(56,189,248,.6)}}
.app span{{color:#A3B1C6;font-size:12px;font-weight:400}}
@media (max-width:420px){{.grid{{gap:8px}}.card{{padding:18px 16px}}body{{padding:16px 10px 24px}}}}
@media (prefers-reduced-motion:reduce){{*{{transition:none!important}}}}
</style></head><body><div class="wrap">
<div class="brand">
<svg width='50' height='50' viewBox='0 0 64 64' role='img' aria-label='AZARAKHSH' style='filter:drop-shadow(0 0 14px rgba(255,178,36,.4))'><defs><linearGradient id='az-bg' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='#16233C'/><stop offset='.55' stop-color='#0C101B'/><stop offset='1' stop-color='#05070C'/></linearGradient><linearGradient id='az-bolt' x1='0' y1='0' x2='.6' y2='1'><stop offset='0' stop-color='#FFE9B0'/><stop offset='.55' stop-color='#FFB224'/><stop offset='1' stop-color='#FF8A1E'/></linearGradient></defs><rect x='.75' y='.75' width='62.5' height='62.5' rx='17.5' fill='url(#az-bg)' stroke='#38BDF8' stroke-opacity='.45' stroke-width='1.5'/><path d='M38 6L18 38h11l-3 20 22-32H36z' fill='url(#az-bolt)' stroke='url(#az-bolt)' stroke-width='3' stroke-linejoin='round'/></svg>
<div><div class="brand-name" dir="ltr">AZARAKHSH</div><div class="brand-sub">اشتراک Sudoku</div></div></div>
<div class="card">
<h1 dir="ltr">{name}</h1>
<p class="muted">اشتراک Sudoku آذرخش</p>
<span class="badge {status_cls}">{status_fa}</span>
{reason_block}
<div class="bar"><div class="fill"></div></div>
<p class="muted">{used_s} از {total_s} مصرف شده ({percent:.1}٪)</p>
</div>
<div class="card"><div class="grid">
<div class="kv"><div class="k">حجم اولیه (کل)</div><div class="v">{total_s}</div></div>
<div class="kv"><div class="k">مصرف‌شده</div><div class="v">{used_s}</div></div>
<div class="kv"><div class="k">باقی‌مانده</div><div class="v">{remaining_s}</div></div>
<div class="kv"><div class="k">وضعیت</div><div class="v">{status_fa}</div></div>
<div class="kv"><div class="k">تاریخ انقضا</div><div class="v" dir="ltr">{expiry_date}</div></div>
<div class="kv"><div class="k">روز باقی‌مانده</div><div class="v">{days_s}</div></div>
</div></div>
{apps_block}
{cfg_block}
<div class="actions">
<button type="button" class="ghost" onclick="copyText(location.origin+location.pathname,this)">کپی لینک اشتراک</button>
{sub_qr_block}
</div>
<p class="muted" style="text-align:center;margin-top:14px">لینک اشتراک را در یکی از برنامه‌های پشتیبانی‌کننده Sudoku وارد کنید تا کانفیگ خودکار دریافت شود.</p>
</div>
<script>
function done(btn){{var o=btn.innerHTML;btn.textContent='کپی شد ✓';setTimeout(function(){{btn.innerHTML=o}},1600)}}
function fallbackCopy(text){{var ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.focus();ta.select();try{{document.execCommand('copy')}}catch(e){{}}document.body.removeChild(ta)}}
function copyText(text,btn){{if(navigator.clipboard&&window.isSecureContext){{navigator.clipboard.writeText(text).then(function(){{done(btn)}},function(){{fallbackCopy(text);done(btn)}})}}else{{fallbackCopy(text);done(btn)}}}}
function copyCfg(btn){{copyText(document.getElementById('cfg').value,btn)}}
function toggleQr(){{var el=document.getElementById('qr');if(el)el.hidden=!el.hidden}}
function toggleSubQr(){{var el=document.getElementById('qr-sub');if(el)el.hidden=!el.hidden}}
function importApp(app,btn){{
var base=location.origin+location.pathname;var enc=encodeURIComponent;
var cfg=document.getElementById('cfg');
var url={{cmfa:'clashmeta://install-config?url='+enc(base+'?format=clash')+'&name='+enc('AZARAKHSH Sudoku'),
hiddify:'hiddify://import/'+enc(base+'?format=singbox')+'#AZARAKHSH-Sudoku',
link:cfg?cfg.value:base}}[app];
copyText(base,btn);
setTimeout(function(){{location.href=url}},350)}}
</script>
</body></html>"#,
        used_s = fmt_bytes(used), expiry_date = fmt_date(expires),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_page_renders_full_ui_with_reason() {
        let user = json!({"name":"ali","status":"active","used_bytes":0,
            "volume_limit_bytes":1073741824,"expires_at":null});
        let html = render_page(&user, "tok123", None,
            Some("سرویس Sudoku هنوز فعال نشده است؛ مدیر پنل باید آن را روشن کند."));
        assert!(html.contains("dir=\"rtl\"") && html.contains("AZARAKHSH"));
        assert!(html.contains("هنوز فعال نشده"));
        assert!(html.contains("کپی لینک اشتراک") && html.contains("QR لینک اشتراک"));
        assert!(!html.contains("sudoku://"), "no config while unavailable");
    }
    #[test]
    fn active_page_has_app_buttons_and_qr() {
        let user = json!({"name":"ali","status":"active","used_bytes":0,
            "volume_limit_bytes":0,"expires_at":null});
        let html = render_page(&user, "tok123",
            Some("sudoku://example"), None);
        for app in ["Clash Meta","Hiddify","Sudodroid","ZedSecure",
                    "Anywhere Proxy","Sudoku Desktop","FlClash"] {
            assert!(html.contains(app), "missing {app}");
        }
        assert!(html.contains("تأیید نشده"));
    }
}
