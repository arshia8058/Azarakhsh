use crate::{audit, auth::AdminCtx, dashboard, geo, now, protocols, random_hex, secrets, settings,
            sha256_hex, users, ApiError, ApiResult, AppState};
use axum::{extract::{Path, Query, State}, http::{header, HeaderMap, StatusCode},
           response::{IntoResponse, Response}, Extension, Json};
use serde::Deserialize;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

/// Issue (or rotate) a subscription token. The SHA-256 hash is what
/// public lookup uses; an encrypted copy is kept alongside so admins
/// can reveal the *existing* link/QR later without rotating (rotate
/// invalidates the link the user already imported). Encrypted with
/// the server secret key when configured, like user credentials.
pub async fn issue_token(pool: &SqlitePool, user_id: i64) -> ApiResult<String> {
    let token = random_hex(24);
    let stored = secrets::encrypt_secret(&token).map_err(ApiError::internal)?;
    sqlx::query(
        "INSERT INTO subscriptions(user_id,token_hash,token_encrypted,revoked,created_at,rotated_at) VALUES(?,?,?,0,?,?) \
         ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash, token_encrypted=excluded.token_encrypted, revoked=0, rotated_at=excluded.rotated_at")
        .bind(user_id).bind(sha256_hex(token.as_bytes())).bind(stored).bind(now()).bind(now())
        .execute(pool).await?;
    Ok(token)
}

/// Reveal the current token from its encrypted copy. None for legacy
/// rows issued before migration 0006 (hash only) or when the server
/// key cannot decrypt — the admin must rotate once in that case.
pub fn reveal_token(stored: Option<&str>) -> Option<String> {
    let stored = stored.filter(|s| !s.is_empty())?;
    secrets::decrypt_secret(stored).ok().filter(|t| !t.is_empty())
}

pub async fn status_json(pool: &SqlitePool, user_id: i64) -> Value {
    let row = sqlx::query("SELECT revoked,created_at,rotated_at,token_encrypted FROM subscriptions WHERE user_id=?")
        .bind(user_id).fetch_optional(pool).await.ok().flatten();
    match row {
        Some(r) => {
            let revoked = r.get::<i64,_>("revoked") != 0;
            let url = if revoked { None } else {
                reveal_token(r.get::<Option<String>,_>("token_encrypted").as_deref())
                    .map(|t| format!("/sub/{t}"))
            };
            json!({"exists": true, "revoked": revoked,
                "url": url, "subscription_url": url,
                "link_revealable": url.is_some(),
                "created_at": r.get::<i64,_>("created_at"), "rotated_at": r.get::<Option<i64>,_>("rotated_at")})
        },
        None => json!({"exists": false, "revoked": false, "url": null,
            "subscription_url": null, "link_revealable": false}),
    }
}

pub async fn rotate(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = users::fetch_user_scoped(&pool, &ctx, id).await?;
    let token = issue_token(&pool, id).await?;
    audit::log(&pool, Some(ctx.admin_id), "subscription.rotate", &id.to_string(), "").await;
    users::log_event(&pool, Some(id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "subscription_rotate", "").await;
    Ok(Json(json!({"token": token, "url": format!("/sub/{token}"),
                   "subscription_url": format!("/sub/{token}")})))
}

/// GET /api/subscriptions — admin list, including the current link
/// (from the encrypted token copy) so copy/QR work without rotating.
/// Legacy hash-only rows return url=null until rotated once.
pub async fn list_subscriptions(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access subscriptions")); }
    let pool = state.pool().await;
    let rows = if ctx.is_operator() {
        sqlx::query(
            "SELECT s.id AS id, s.user_id AS user_id, u.username AS user_name, \
                    s.revoked AS revoked, s.created_at AS created_at, s.rotated_at AS rotated_at, s.token_encrypted AS token_encrypted \
             FROM subscriptions s JOIN users u ON u.id = s.user_id \
             WHERE u.owner_admin_id=? ORDER BY s.id")
            .bind(ctx.admin_id).fetch_all(&pool).await?
    } else {
        sqlx::query(
            "SELECT s.id AS id, s.user_id AS user_id, u.username AS user_name, \
                    s.revoked AS revoked, s.created_at AS created_at, s.rotated_at AS rotated_at, s.token_encrypted AS token_encrypted \
             FROM subscriptions s JOIN users u ON u.id = s.user_id ORDER BY s.id")
            .fetch_all(&pool).await?
    };
    let items: Vec<Value> = rows.iter().map(|r| {
        let revoked = r.get::<i64, _>("revoked") != 0;
        let created: i64 = r.get("created_at");
        let rotated: Option<i64> = r.get("rotated_at");
        let url = if revoked { None } else {
            reveal_token(r.get::<Option<String>, _>("token_encrypted").as_deref())
                .map(|t| format!("/sub/{t}"))
        };
        json!({
            "url": url, "subscription_url": url, "link_revealable": url.is_some(),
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
    let user = users::fetch_user_scoped(&pool, &ctx, user_id).await?;
    let token = issue_token(&pool, user_id).await?;
    users::log_event(&pool, Some(user_id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "subscription_rotate", "").await;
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
    let user = users::fetch_user_scoped(&pool, &ctx, user_id).await?;
    sqlx::query("UPDATE subscriptions SET revoked=1 WHERE id=?").bind(id).execute(&pool).await?;
    users::log_event(&pool, Some(user_id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "subscription_revoke", "").await;
    audit::log(&pool, Some(ctx.admin_id), "subscription.revoke", &user_id.to_string(), "").await;
    Ok(Json(json!({"ok": true, "id": id, "user_id": user_id, "status": "revoked"})))
}

pub async fn revoke(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let user = users::fetch_user_scoped(&pool, &ctx, id).await?;
    sqlx::query("UPDATE subscriptions SET revoked=1 WHERE user_id=?").bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "subscription.revoke", &id.to_string(), "").await;
    users::log_event(&pool, Some(id), user["username"].as_str().unwrap_or(""), Some(&ctx),
        "subscription_revoke", "").await;
    Ok(Json(json!({"ok": true})))
}

pub async fn get_status(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                        Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access subscriptions")); }
    let pool = state.pool().await;
    users::fetch_user_scoped(&pool, &ctx, id).await?;
    Ok(Json(status_json(&pool, id).await))
}

async fn wg_server_public(pool: &SqlitePool) -> ApiResult<String> {
    let priv_b64 = settings::wg_server_private(pool).await
        .map_err(ApiError::internal)?;
    let bytes = B64.decode(&priv_b64).unwrap_or_default();
    if bytes.len() != 32 { return Ok(String::new()); }
    let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(bytes.as_slice()).unwrap());
    Ok(B64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()))
}

/// Build all enabled client links for a user from stored credentials + settings.
pub async fn build_links(pool: &SqlitePool, user: &Value) -> ApiResult<Vec<(String, String)>> {
    let map = settings::get_all(pool).await;
    let host = map.get("host").cloned().unwrap_or_else(|| "example.com".into());
    let wg_pub = wg_server_public(pool).await?;
    let rows = sqlx::query(
        "SELECT protocol,credential,extra_json FROM user_protocols WHERE user_id=? AND enabled=1")
        .bind(user["id"].as_i64().unwrap_or(0)).fetch_all(pool).await?;
    // Decrypt credentials only here, where links are built. A
    // decrypt failure (wrong/missing key, tamper) is a clear error,
    // never a silently missing/broken config.
    let mut credentials: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for r in &rows {
        let proto: String = r.get("protocol");
        let cred = secrets::decrypt_secret(&r.get::<String, _>("credential"))
            .map_err(|e| ApiError::internal(
                format!("credential for {proto}: {e}")))?;
        credentials.insert(proto, cred);
    }
    let geo = geo::from_map(&map);
    let mut out = vec![];
    // Stable protocol order; globally disabled protocols are excluded.
    // Every config name is "<flag> <Country> | <PROTOCOL>" from the
    // detected/manual server location (🌐 Unknown until detected).
    // Enabled inbounds drive vless/vmess/trojan/shadowsocks links.
    let selected = crate::inbounds::user_inbound_ids(
        pool, user["id"].as_i64().unwrap_or(0)).await;
    // Effective front: env, else entry_domain setting. Every
    // link below (domain inbounds, direct-host fallback, MTProto
    // shared-front) resolves against this one domain.
    let front = crate::inbounds::effective_front_domain_from_map(&map);
    let route = user["connection_route"].as_str().unwrap_or("all");
    let cdn_domain = crate::inbounds::normalize_front_domain(map.get("cdn_domain").map(|s| s.as_str()).unwrap_or(""));
    let cdn_ips: Vec<String> = map.get("cdn_edge_ips").cloned().unwrap_or_default()
        .split(',').map(|x| x.trim().to_string()).filter(|x| x.parse::<std::net::Ipv4Addr>().is_ok()).collect();
    for ib in crate::inbounds::list_inbounds(pool).await.iter().filter(|i| i.enabled && settings::protocol_settings(&map,&i.protocol).enabled)
        .filter(|i| selected.as_ref().is_none_or(|ids| ids.contains(&i.id))) {
        if let Some(r) = rows.iter().find(|r| r.get::<String, _>("protocol") == ib.protocol) {
            let extra: Value = serde_json::from_str(&r.get::<String, _>("extra_json"))
                .map_err(|e| ApiError::internal(format!(
                    "corrupt extra_json for {}: {e}", ib.protocol)))?;
            // CDN-only duplicate inbounds (live hack rows) are not direct.
            let is_cdn_row = ib.tag.to_ascii_lowercase().contains("cdnarvan");
            if route != "cdn" && !is_cdn_row {
            match crate::inbounds::inbound_link_with(ib,
                &credentials[&ib.protocol], &extra, &host, &geo,
                &front, crate::inbounds::front_port()) {
                Ok(link) => out.push((ib.protocol.clone(), link)),
                // Never silently drop a config: a missing link with
                // no trace is how "only WireGuard works" hid.
                Err(e) => tracing::warn!(
                    "subscription link skipped: inbound {} protocol {}: {e}",
                    ib.tag, ib.protocol),
            }
            }
            if route != "direct" && matches!(ib.transport.as_str(),"ws"|"xhttp") && !cdn_domain.is_empty() {
                let ips: Vec<String> = if cdn_ips.is_empty() { vec![cdn_domain.clone()] } else { cdn_ips.clone() };
                for ip in &ips {
                    match crate::inbounds::inbound_link_cdn(ib,&credentials[&ib.protocol],&extra,&geo,ip,&cdn_domain) {
                        Ok(link) => out.push((ib.protocol.clone(), link)),
                        Err(e) => tracing::warn!("cdn link skipped {}: {e}", ib.tag),
                    }
                }
            }
        }
    }
    for proto in protocols::PROTOCOLS {
        // UDP/raw/MTProto cannot traverse HTTP CDN: direct route only.
        if route == "cdn" { continue; }
        // Inbound protocols handled above.
        if crate::inbounds::INBOUND_PROTOCOLS.contains(&proto) { continue; }
        let ps = settings::protocol_settings(&map, proto);
        if !ps.enabled { continue; }
        // Sudoku verified gate: no link (base64, Clash or page —
        // all derive from build_links) until an admin confirms a
        // real phone test. Never emit a fake/experimental link.
        if proto == "sudoku" && !ps.sudoku_verified { continue; }
        // Hysteria2 verified gate (same pattern): no link in any
        // format (raw/HTML/Clash/sing-box all derive from
        // build_links) until enabled AND verified after a real
        // phone test.
        if proto == "hysteria2" && !ps.hysteria2_verified { continue; }
        if let Some(r) = rows.iter().find(|r| r.get::<String, _>("protocol") == proto) {
            // Direct protocols (UDP WG/AWG/Hysteria2, raw Sudoku,
            // non-shared MTProto) dial the host IP / own domain,
            // never the go.altare HTTPS-proxy panel domain: it
            // does not forward UDP or allocated raw ports.
            // MTProto sharing the front port keeps the front
            // domain (nginx stream SNI split).
            let entry_ip = map.get("entry_public_ip").cloned()
                .unwrap_or_default();
            let proto_host = if proto == "mtproto" {
                protocols::mtproto_endpoint_host(
                    &ps.host, &host, &front,
                    &entry_ip, ps.port, crate::inbounds::front_port())
            } else {
                protocols::direct_endpoint_host(
                    &ps.host, &host, &front,
                    &entry_ip)
            };
            let extra: Value = serde_json::from_str(&r.get::<String, _>("extra_json"))
                .map_err(|e| ApiError::internal(format!(
                    "corrupt extra_json for {proto}: {e}")))?;
            let name = geo::config_name(&geo, proto);
            let ctx = protocols::LinkCtx { host: &proto_host, port: ps.port,
                name: &name, wg_server_public: &wg_pub,
                transport: &ps.transport, security: &ps.security, path: &ps.path,
                sni: &ps.sni, insecure: ps.insecure, pinned_ca256: &ps.pinned_ca256, mtu: ps.mtu,
                keepalive: ps.keepalive, dns: &ps.dns,
                up_mbps: ps.up_mbps, down_mbps: ps.down_mbps,
                obfs_password: &ps.obfs_password, wg_ws: ps.wg_ws, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
            // MTProto: secret GROUPS in telemt — the user's sponsor
            // channel group secret + sponsor SNI, or (sponsor active)
            // the direct instance's secret + direct SNI so nginx
            // routes them to the direct-DC core, never the ME hop.
            let (cred, mt_sni) = if proto == "mtproto" {
                if ps.mtproto_secret.is_empty() {
                    tracing::warn!("mtproto link skipped: shared secret not configured");
                    continue;
                }
                let (direct_sni, _) = crate::sponsor::effective_direct_sni(
                    &ps.mtproto_direct_sni, &ps.sni);
                crate::sponsor::effective_link(
                    pool, user["id"].as_i64().unwrap_or(0),
                    &ps.mtproto_secret, &ps.sni, &direct_sni).await?
            } else { (credentials[proto].clone(), String::new()) };
            let link_result = if proto == "sudoku" {
                protocols::sudoku_link(&cred, &proto_host, ps.port, &name,
                    &ps.sudoku_httpmask_mode, ps.sudoku_packed_downlink)
            } else if proto == "mtproto" {
                let mt_ctx = protocols::LinkCtx { sni: &mt_sni, ..ctx };
                protocols::client_link(proto, &cred, &extra, &mt_ctx)
            } else {
                protocols::client_link(proto, &cred, &extra, &ctx)
            };
            match link_result {
                Ok(link) => {
                    out.push((proto.to_string(), link));
                    // AmneziaWG variant (Iran): same keypair, obfuscated
                    // handshake on the AWG UDP port, endpoint on the
                    // front domain when one is configured. Plain
                    // WireGuard above stays untouched.
                    if proto == "wireguard" && ps.awg_enabled {
                        // AWG is UDP like plain WG: same direct
                        // host, never the proxy/front domain when
                        // that is go.altare (proto_host already
                        // resolved it).
                        let awg_host = proto_host.clone();
                        let awg_name = format!("{name} AmneziaWG");
                        let awg_ctx = protocols::LinkCtx { host: &awg_host,
                            port: ps.awg_port, name: &awg_name, ..ctx };
                        out.push(("amneziawg".to_string(),
                            protocols::amneziawg_link(&cred, &extra, &awg_ctx)));
                    }
                }
                Err(e) => tracing::warn!(
                    "subscription link skipped: protocol {proto}: {e}"),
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
    // Standard header clients (v2rayNG, Streisand, Hiddify, Clash,
    // Shadowrocket, Happ) read to show remaining volume + time
    // inside the app: total=0 / expire=0 mean unlimited.
    format!("upload={}; download={}; total={}; expire={}",
        user["upload_bytes"].as_i64().unwrap_or(0).max(0),
        user["download_bytes"].as_i64().unwrap_or(0).max(0),
        user["volume_limit_bytes"].as_i64().unwrap_or(0).max(0),
        user["expires_at"].as_i64().unwrap_or(0).max(0))
}

/// Smart-subscription headers on every raw format, like Arshia-Panel:
/// usage/expiry for the client UI, profile title (base64: prefix is
/// what clients expect), auto-update interval (hours) and the
/// human subscription page URL.
fn add_sub_headers(resp: &mut Response, user: &Value, token: &str, host: Option<&str>) {
    let h = resp.headers_mut();
    h.insert("subscription-userinfo", userinfo_header(user).parse().unwrap());
    let title = format!("AZARAKHSH · {}", user["username"].as_str().unwrap_or(""));
    h.insert("profile-title",
        format!("base64:{}", B64.encode(title)).parse().unwrap());
    h.insert("profile-update-interval", "1".parse().unwrap());
    if let Some(host) = host.filter(|s| !s.is_empty()) {
        if let Ok(v) = format!("https://{host}/sub/{token}").parse() {
            h.insert("profile-web-page-url", v);
        }
    }
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
}

#[derive(Deserialize, Default)]
pub struct SubQuery {
    /// Explicit override: `html` = subscription page, `raw` = base64.
    pub format: Option<String>,
}

/// Browsers send `Accept: text/html,...`; proxy clients send `*/*` or a
/// plain-text accept. Only an explicit text/html accept (or ?format=html)
/// gets the page, so client imports keep receiving base64.
pub fn wants_html(accept: Option<&str>, format: Option<&str>) -> bool {
    match format {
        Some("html") => true,
        Some("raw") | Some("base64") | Some("text")
        | Some("clash") | Some("singbox") | Some("sing-box") => false,
        _ => accept.map(|a| a.contains("text/html")).unwrap_or(false),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

fn fmt_bytes(n: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n.max(0) as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 { v /= 1024.0; i += 1; }
    if i == 0 { format!("{} B", n.max(0)) } else { format!("{v:.2} {}", UNITS[i]) }
}

fn fmt_date(epoch: Option<i64>) -> String {
    match epoch {
        Some(e) if e > 0 => dashboard::date_string(e),
        _ => "بدون انقضا".to_string(),
    }
}

/// Inline SVG QR for one config link, generated in-process (no external
/// assets). Empty string if the link is too long to encode.
fn qr_svg(link: &str) -> String {
    use qrcode::render::svg;
    match qrcode::QrCode::new(link.as_bytes()) {
        Ok(code) => code.render::<svg::Color>()
            .min_dimensions(180, 180)
            .dark_color(svg::Color("#080711"))
            .light_color(svg::Color("#ffffff"))
            .build(),
        Err(_) => String::new(),
    }
}

/// Premium Dark, RTL, responsive per-user subscription page. Embedded in
/// the binary (no external assets), data straight from the DB. Shows no
/// admin information; configs shown are exactly this user's own links
/// (same generation as the base64 form), each copyable one by one with
/// its own QR code, like Arshia-Panel.
pub fn render_sub_page(user: &Value, links: &[(String, String)], geo: &geo::GeoInfo, token: &str) -> String {
    let username = html_escape(user["username"].as_str().unwrap_or(""));
    let status = user["status"].as_str().unwrap_or("active");
    let (status_fa, status_cls) = match status {
        "active" => ("فعال", "ok"),
        "expired" => ("منقضی", "bad"),
        "volume_exceeded" => ("اتمام حجم", "bad"),
        "not_started" => ("هنوز شروع نشده", "bad"),
        _ => ("غیرفعال", "bad"),
    };
    let expiry_message = user["expiry_message"].as_str().unwrap_or("");
    let default_message = match status {
        "expired" => "اشتراک شما منقضی شده است. برای تمدید با پشتیبانی در تماس باشید.",
        "volume_exceeded" => "حجم اشتراک شما تمام شده است. برای افزایش حجم با پشتیبانی در تماس باشید.",
        "not_started" => "اشتراک شما هنوز شروع نشده است؛ کانفیگ‌ها از تاریخ شروع فعال می‌شوند.",
        "disabled" => "اشتراک شما غیرفعال است. برای فعال‌سازی با پشتیبانی در تماس باشید.",
        _ => "",
    };
    let shown_message = if expiry_message.is_empty() { default_message } else { expiry_message };
    let expiry_block = if status != "active" && !shown_message.is_empty() {
        format!("<p class=\"muted\">{}</p>", html_escape(shown_message))
    } else { String::new() };
    let used = user["used_bytes"].as_i64().unwrap_or(0);
    let total = user["volume_limit_bytes"].as_i64().unwrap_or(0);
    let unlimited = total == 0;
    let remaining = if unlimited { 0 } else { (total - used).max(0) };
    let percent = if unlimited { 0.0 }
        else { (used as f64 / total as f64 * 100.0).clamp(0.0, 100.0) };
    let expires = user["expires_at"].as_i64();
    let days_left = expires.filter(|e| *e > 0)
        .map(|e| ((e - now()).max(0) as f64 / 86_400.0).ceil() as i64);
    let location = if geo.known() {
        let city = if geo.city.is_empty() { String::new() }
            else { format!(" — {}", html_escape(&geo.city)) };
        format!("{} {}{}", geo.flag(), html_escape(&geo.country_name), city)
    } else {
        "🌐 Unknown".to_string()
    };
    let servers: String = if links.is_empty() {
        "<p class=\"muted\">کانفیگ فعالی وجود ندارد.</p>".to_string()
    } else {
        links.iter().enumerate().map(|(i, (proto, link))| {
            let qr = qr_svg(link);
            let qr_block = if qr.is_empty() { String::new() } else {
                format!(r#"<button type="button" class="ghost" onclick="toggleQr({i})">QR</button>
<div class="qr" id="qr-{i}" hidden>{qr}</div>"#)
            };
            // WireGuard also gets a standard .conf download: several
            // clients mishandle wireguard:// links (routeless /
            // AmneziaWG-obfs import) while the plain .conf works.
            // AmneziaWG gets its own .conf download (route already
            // existed): the official AmneziaWG app imports the
            // .conf file directly, which is the reliable path when
            // amneziawg:// links are mishandled.
            let wg_block = if proto == "wireguard" && !token.is_empty() {
                format!(r#"<a class="ghost dl" href="/sub/{token}/wireguard.conf" download>دانلود فایل WireGuard</a>"#,
                    token = html_escape(token))
            } else if proto == "amneziawg" && !token.is_empty() {
                format!(r#"<a class="ghost dl" href="/sub/{token}/amneziawg.conf" download>دانلود فایل AmneziaWG</a>"#,
                    token = html_escape(token))
            } else { String::new() };
            let sudoku_hint = if proto == "sudoku" {
                r#"<p class="muted" style="margin:10px 0 0">Sudoku با برنامه‌های سازگار با <b dir="ltr">Sudoku</b> مثل <b dir="ltr">Hiddify</b> یا <b dir="ltr">Clash Meta</b> کار می‌کند؛ این کانفیگ را جدا کپی کنید (داخل لینک اشتراک پایه نیست).</p>"#
            } else { "" };
            let awg_hint = if proto == "amneziawg" {
                r#"<p class="muted" style="margin:10px 0 0">برای AmneziaWG برنامه رسمی <b dir="ltr">AmneziaWG</b> را نصب کنید، فایل <span dir="ltr">.conf</span> را با دکمه بالا دانلود کنید و داخل برنامه از بخش افزودن تونل، همان فایل را وارد (Import) کنید.</p>"#
            } else { "" };
            format!(r#"<div class="cfg">
<div class="cfg-head"><span class="cfg-name">{name}</span><span class="muted" dir="ltr">{proto}</span></div>
<textarea class="cfg-link" dir="ltr" readonly rows="2" id="cfg-{i}">{link}</textarea>
<div class="cfg-actions">
<button type="button" class="copy" data-copy-target="cfg-{i}" onclick="copyCfg(this)">کپی کانفیگ</button>
{wg_block}
{qr_block}
</div>{awg_hint}{sudoku_hint}</div>"#,
                name = html_escape(&geo::config_name(geo, proto)),
                proto = html_escape(proto),
                link = html_escape(link))
        }).collect()
    };
    let all_links = html_escape(
        &links.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n"));
    // Subscription-link QR (relative path; scanners on the same origin
    // resolve it, and the copy button gives the absolute URL).
    let sub_qr = if token.is_empty() { String::new() } else {
        qr_svg(&format!("/sub/{token}"))
    };
    let sub_qr_block = if sub_qr.is_empty() { String::new() } else {
        format!(r#"<button type="button" class="ghost" onclick="toggleQr('sub')">QR لینک اشتراک</button>
<div class="qr" id="qr-sub" hidden>{sub_qr}</div>"#)
    };
    let guides = r#"<div class="card"><h2>راهنمای نصب برنامه</h2>
<div class="guide"><h3>📱 اندروید (Android)</h3>
<p class="muted">برنامه <b dir="ltr">v2rayNG</b> یا <b dir="ltr">Hiddify</b> را نصب کنید، بعد «کپی لینک اشتراک» را بزنید و در برنامه از بخش افزودن اشتراک (Subscription) لینک را وارد کنید؛ یا هر کانفیگ را جدا کپی و وارد کنید.</p></div>
<div class="guide"><h3>🍎 آیفون (iOS)</h3>
<p class="muted">برنامه <b dir="ltr">Streisand</b> یا <b dir="ltr">Shadowrocket</b> را نصب کنید، لینک اشتراک را کپی کنید و در برنامه گزینه افزودن از کلیپ‌بورد/اشتراک را بزنید؛ یا QR هر کانفیگ را اسکن کنید.</p></div>
<div class="guide"><h3>💻 ویندوز (Windows)</h3>
<p class="muted">برنامه <b dir="ltr">v2rayN</b> یا <b dir="ltr">Hiddify</b> را نصب کنید، لینک اشتراک را در بخش Subscription اضافه کنید و به‌روزرسانی اشتراک را بزنید تا همه کانفیگ‌ها بیایند.</p></div>
<div class="guide"><h3>🛡 AmneziaWG</h3>
<p class="muted">برنامه رسمی <b dir="ltr">AmneziaWG</b> را نصب کنید. در بخش کانفیگ‌ها روی «دانلود فایل AmneziaWG» بزنید، بعد داخل برنامه از بخش افزودن تونل، فایل <span dir="ltr">.conf</span> دانلودشده را وارد (Import) و اتصال را روشن کنید. فایل AmneziaWG با برنامه معمولی WireGuard کار نمی‌کند و برعکس.</p></div>
<p class="muted">بعد از وارد کردن اشتراک، یک کانفیگ را انتخاب و اتصال را روشن کنید. اگر کانفیگی وصل نشد، کانفیگ دیگری را امتحان کنید.</p>
</div>"#;
    let total_s = if unlimited { "نامحدود".to_string() } else { fmt_bytes(total) };
    let remaining_s = if unlimited { "نامحدود".to_string() } else { fmt_bytes(remaining) };
    let days_s = days_left.map(|d| d.to_string()).unwrap_or_else(|| "—".into());
    format!(r#"<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>AZARAKHSH — اشتراک {username}</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 64 64%27%3E%3Crect width=%2764%27 height=%2764%27 rx=%2716%27 fill=%27%2305070C%27/%3E%3Cpath d=%27M39 4L16 39h12l-3 21 25-35H37z%27 fill=%27%23FFB224%27 stroke=%27%23FFB224%27 stroke-width=%273%27 stroke-linejoin=%27round%27/%3E%3C/svg%3E">
<style>
/* AZARAKHSH identity: obsidian night, amber bolt, ice-blue storm front,
   bolt-cut corners. Self-contained: no external assets. */
*{{box-sizing:border-box}}
body{{margin:0;color:#F4F7FC;min-height:100dvh;
font-family:"Vazirmatn Variable",Vazirmatn,Tahoma,system-ui,-apple-system,"Segoe UI",sans-serif;
padding:22px 14px 30px;background-color:#05070C;background-image:
radial-gradient(760px 380px at 85% -8%,rgba(56,189,248,.16),transparent 62%),
radial-gradient(640px 420px at 8% 108%,rgba(255,178,36,.12),transparent 60%),
repeating-linear-gradient(115deg,rgba(125,211,252,.035) 0 1px,transparent 1px 16px),
linear-gradient(180deg,#0A1120 0%,#05070C 46%,#030408 100%);
background-attachment:fixed}}
::selection{{background:rgba(255,178,36,.4)}}
.wrap{{max-width:560px;margin:0 auto;position:relative}}
.brand{{display:flex;align-items:center;gap:12px;margin-bottom:16px}}
.brand-name{{font-weight:800;font-size:21px;letter-spacing:.14em}}
.brand-sub{{color:#A3B1C6;font-size:13px}}
.card{{position:relative;background:linear-gradient(160deg,rgba(125,211,252,.06),transparent 45%),#0C101B;
border:1px solid #26334C;padding:22px;margin-bottom:14px;
clip-path:polygon(0 0,calc(100% - 20px) 0,100% 20px,100% 100%,20px 100%,0 calc(100% - 20px));
box-shadow:0 14px 34px rgba(0,0,0,.45)}}
.card::before{{content:"";position:absolute;top:0;inset-inline-start:20px;width:38px;height:2px;
background:linear-gradient(90deg,#FFB224,rgba(255,178,36,0));transform:skewX(-32deg)}}
[dir="rtl"] .card::before{{background:linear-gradient(-90deg,#FFB224,rgba(255,178,36,0))}}
h1{{font-size:24px;margin:0 0 4px;letter-spacing:.01em}}.muted{{color:#A3B1C6;font-size:13px;line-height:1.9}}
.badge{{display:inline-block;padding:3px 14px;font-size:13px;font-weight:800;
clip-path:polygon(0 0,calc(100% - 8px) 0,100% 8px,100% 100%,8px 100%,0 calc(100% - 8px))}}
.ok{{background:rgba(52,211,153,.16);color:#34D399;border:1px solid rgba(52,211,153,.4)}}
.bad{{background:rgba(255,80,80,.13);color:#ff8a8a;border:1px solid rgba(255,80,80,.4)}}
.bar{{height:12px;background:#070B13;border:1px solid #17202F;overflow:hidden;margin:14px 0 6px;
clip-path:polygon(0 0,calc(100% - 7px) 0,100% 7px,100% 100%,7px 100%,0 calc(100% - 7px))}}
.fill{{height:100%;width:{percent:.1}%;
background:linear-gradient(90deg,#FF8A1E,#FFB224 55%,#FFE9B0);
box-shadow:0 0 16px rgba(255,178,36,.55)}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
.kv{{background:linear-gradient(180deg,#121826,#0A0F1A);border:1px solid #17202F;padding:12px 14px;
clip-path:polygon(0 0,calc(100% - 12px) 0,100% 12px,100% 100%,12px 100%,0 calc(100% - 12px))}}
.kv .k{{color:#A3B1C6;font-size:12px;margin-bottom:4px}}.kv .v{{font-weight:800;font-size:16px}}
button{{width:100%;padding:14px;border:none;color:#05070C;
background:linear-gradient(120deg,#FFE9B0,#FFB224 45%,#FF8A1E);
font-size:16px;font-weight:800;cursor:pointer;font-family:inherit;
clip-path:polygon(0 0,calc(100% - 10px) 0,100% 10px,100% 100%,10px 100%,0 calc(100% - 10px));
box-shadow:0 0 24px rgba(255,178,36,.25);transition:filter .15s,transform .1s;
-webkit-tap-highlight-color:transparent}}
button:hover{{filter:brightness(1.07)}}button:active{{transform:scale(.985)}}
button:focus-visible,a:focus-visible,textarea:focus-visible{{outline:2px solid #38BDF8;outline-offset:2px}}
h2{{font-size:16px;margin:0 0 12px;font-weight:800}}
h2::before{{content:"";display:inline-block;width:3px;height:16px;margin-inline-end:9px;
vertical-align:-2px;background:linear-gradient(180deg,#FFB224,#38BDF8);
clip-path:polygon(0 0,100% 0,100% 65%,0 100%)}}
.cfg{{background:linear-gradient(180deg,#121826,#0A0F1A);border:1px solid #26334C;
padding:14px;margin-bottom:12px;
clip-path:polygon(0 0,calc(100% - 16px) 0,100% 16px,100% 100%,16px 100%,0 calc(100% - 16px))}}
.cfg:last-child{{margin-bottom:0}}
.cfg-head{{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px}}
.cfg-name{{font-weight:800}}
.cfg-head .muted{{color:#7DD3FC;font-weight:700}}
.cfg-link{{width:100%;background:#05070C;color:#FFCF6B;border:1px solid #17202F;
padding:10px;font-size:12px;resize:none;word-break:break-all;font-family:ui-monospace,monospace;
clip-path:polygon(0 0,calc(100% - 9px) 0,100% 9px,100% 100%,9px 100%,0 calc(100% - 9px))}}
.cfg-actions{{display:flex;gap:8px;margin-top:10px}}
.cfg-actions .copy{{flex:1;padding:12px;font-size:15px}}
.cfg-actions .ghost{{width:auto;padding:12px 18px;background:rgba(56,189,248,.08);color:#7DD3FC;
border:1px solid rgba(56,189,248,.4);font-size:15px;box-shadow:none}}
.cfg-actions a.dl{{display:inline-flex;align-items:center;text-decoration:none;font-weight:800;
clip-path:polygon(0 0,calc(100% - 10px) 0,100% 10px,100% 100%,10px 100%,0 calc(100% - 10px))}}
.qr{{margin-top:12px;background:#fff;padding:12px;text-align:center;
clip-path:polygon(0 0,calc(100% - 16px) 0,100% 16px,100% 100%,16px 100%,0 calc(100% - 16px))}}
.qr svg{{max-width:200px;height:auto}}
.actions{{display:grid;gap:10px;margin-bottom:14px}}
.actions .ghost{{background:rgba(56,189,248,.08);color:#7DD3FC;
border:1px solid rgba(56,189,248,.4);box-shadow:none}}
.apps{{display:grid;grid-template-columns:1fr 1fr;gap:10px}}
.app{{background:linear-gradient(180deg,#121826,#0A0F1A);color:#F4F7FC;
border:1px solid #26334C;padding:14px 10px;box-shadow:none;
display:flex;flex-direction:column;gap:3px;align-items:center}}
.app:hover{{border-color:rgba(56,189,248,.6);box-shadow:0 0 20px rgba(56,189,248,.18)}}
.app span{{color:#A3B1C6;font-size:12px;font-weight:400}}
.guide{{background:linear-gradient(180deg,#121826,#0A0F1A);border:1px solid #17202F;
padding:12px 14px;margin-bottom:10px;
clip-path:polygon(0 0,calc(100% - 12px) 0,100% 12px,100% 100%,12px 100%,0 calc(100% - 12px))}}
.guide h3{{margin:0 0 6px;font-size:15px}}.guide p{{margin:0;line-height:1.9}}
@media (max-width:420px){{.grid{{grid-template-columns:1fr 1fr;gap:8px}}
.card{{padding:18px 16px}}.cfg-actions{{flex-wrap:wrap}}body{{padding:16px 10px 24px}}
.cfg-actions .ghost{{flex:1}}}}
@media (prefers-reduced-motion:reduce){{*{{transition:none!important}}}}
</style></head><body><div class="wrap">
<div class="brand">
<svg width='50' height='50' viewBox='0 0 64 64' role='img' aria-label='AZARAKHSH' style='filter:drop-shadow(0 0 14px rgba(255,178,36,.4))'><defs><linearGradient id='azarakhsh-bg' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='#16233C'/><stop offset='.55' stop-color='#0C101B'/><stop offset='1' stop-color='#05070C'/></linearGradient><linearGradient id='azarakhsh-bolt' x1='0' y1='0' x2='.6' y2='1'><stop offset='0' stop-color='#FFE9B0'/><stop offset='.55' stop-color='#FFB224'/><stop offset='1' stop-color='#FF8A1E'/></linearGradient></defs><rect x='.75' y='.75' width='62.5' height='62.5' rx='17.5' fill='url(#azarakhsh-bg)' stroke='#38BDF8' stroke-opacity='.45' stroke-width='1.5'/><path d='M38 6L18 38h11l-3 20 22-32H36z' fill='url(#azarakhsh-bolt)' stroke='url(#azarakhsh-bolt)' stroke-width='3' stroke-linejoin='round'/></svg>
<div><div class="brand-name" dir="ltr">AZARAKHSH</div><div class="brand-sub">پنل مدیریت اشتراک</div></div></div>
<div class="card">
<h1 dir="ltr">{username}</h1>
<p class="muted">اشتراک AZARAKHSH</p>
<span class="badge {status_cls}">{status_fa}</span>
{expiry_block}
<div class="bar"><div class="fill"></div></div>
<p class="muted">{used_s} از {total_s} مصرف شده ({percent:.1}٪)</p>
</div>
<div class="card"><div class="grid">
<div class="kv"><div class="k">حجم اولیه (کل)</div><div class="v">{total_s}</div></div>
<div class="kv"><div class="k">مصرف‌شده</div><div class="v">{used_s}</div></div>
<div class="kv"><div class="k">باقی‌مانده</div><div class="v">{remaining_s}</div></div>
<div class="kv"><div class="k">کانفیگ فعال</div><div class="v">{config_count}</div></div>
<div class="kv"><div class="k">تاریخ شروع</div><div class="v" dir="ltr">{start_date}</div></div>
<div class="kv"><div class="k">تاریخ انقضا</div><div class="v" dir="ltr">{expiry_date}</div></div>
<div class="kv"><div class="k">روز باقی‌مانده</div><div class="v">{days_s}</div></div>
<div class="kv"><div class="k">موقعیت سرور</div><div class="v">{location}</div></div>
<div class="kv"><div class="k">آپلود</div><div class="v">{upload_s}</div></div>
<div class="kv"><div class="k">دانلود</div><div class="v">{download_s}</div></div>
</div></div>
<div class="card"><h2>ورود خودکار به برنامه</h2>
<p class="muted" style="margin:0 0 12px">برنامه‌ات رو انتخاب کن تا اشتراک خودش وارد بشه و حجم و زمان باقی‌مانده رو داخل برنامه ببینی. اگه برنامه باز نشد، «کپی لینک اشتراک» رو بزن و دستی واردش کن.</p>
<div class="apps">
<button type="button" class="app" onclick="importApp('v2rayng',this)">v2rayNG<span>اندروید</span></button>
<button type="button" class="app" onclick="importApp('hiddify',this)">Hiddify<span>همه دستگاه‌ها</span></button>
<button type="button" class="app" onclick="importApp('streisand',this)">Streisand<span>آیفون</span></button>
<button type="button" class="app" onclick="importApp('shadowrocket',this)">Shadowrocket<span>آیفون</span></button>
<button type="button" class="app" onclick="importApp('happ',this)">Happ<span>آیفون · اندروید</span></button>
<button type="button" class="app" onclick="importApp('clashmeta',this)">Clash Meta<span>اندروید</span></button>
<button type="button" class="app" onclick="importApp('singbox',this)">sing-box<span>همه دستگاه‌ها</span></button>
</div></div>
<div class="card"><h2>کانفیگ‌ها</h2>
{servers}</div>
<div class="actions">
<button type="button" id="copy-all" onclick="copyAll(this)">کپی همه کانفیگ‌ها</button>
<button type="button" class="ghost" onclick="copyText(location.origin+location.pathname,this)">کپی لینک اشتراک</button>
{sub_qr_block}
</div>
{guides}
<textarea id="all-links" hidden>{all_links}</textarea>
<p class="muted" style="text-align:center;margin-top:14px">لینک اشتراک را در برنامه کلاینت وارد کنید تا کانفیگ‌ها خودکار دریافت شوند، یا هر کانفیگ را جدا کپی کنید.</p>
</div>
<script>
function done(btn){{var o=btn.textContent;btn.textContent='کپی شد ✓';
setTimeout(function(){{btn.textContent=o}},1600)}}
function fallbackCopy(text){{var ta=document.createElement('textarea');
ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
document.body.appendChild(ta);ta.focus();ta.select();
try{{document.execCommand('copy')}}catch(e){{}}document.body.removeChild(ta)}}
function copyText(text,btn){{
if(navigator.clipboard&&window.isSecureContext){{
navigator.clipboard.writeText(text).then(function(){{done(btn)}},
function(){{fallbackCopy(text);done(btn)}});
}}else{{fallbackCopy(text);done(btn)}}}}
function copyCfg(btn){{var el=document.getElementById(btn.getAttribute('data-copy-target'));
copyText(el.value,btn)}}
function copyAll(btn){{copyText(document.getElementById('all-links').value,btn)}}
function toggleQr(i){{var el=document.getElementById('qr-'+i);
if(el)el.hidden=!el.hidden}}
function importApp(app,btn){{
var base=location.origin+location.pathname;
var enc=encodeURIComponent;
var name=enc('AZARAKHSH');
var url={{
v2rayng:'v2rayng://install-sub?url='+enc(base),
hiddify:'hiddify://import/'+base+'#'+name,
streisand:'streisand://import/'+enc(base),
shadowrocket:'shadowrocket://add/sub://'+btoa(base).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')+'?remark='+name,
happ:'happ://add/'+base,
clashmeta:'clashmeta://install-config?url='+enc(base+'?format=clash')+'&name='+name,
singbox:'sing-box://import-remote-profile?url='+enc(base+'?format=singbox')+'#'+name
}}[app];
if(!url)return;
/* Copy first: if the app is not installed the deep link goes
   nowhere, and the user still has the link to paste manually. */
copyText(base,btn);
setTimeout(function(){{location.href=url}},350)}}
</script>
</body></html>"#,
        used_s = fmt_bytes(used),
        upload_s = fmt_bytes(user["upload_bytes"].as_i64().unwrap_or(0)),
        download_s = fmt_bytes(user["download_bytes"].as_i64().unwrap_or(0)),
        config_count = links.len(),
        start_date = fmt_date(user["start_at"].as_i64().or_else(|| user["created_at"].as_i64())),
        expiry_date = fmt_date(expires),
    )
}

/// GET /sub/:token — content negotiation: browsers (Accept: text/html)
/// get the per-user subscription page; proxy clients keep the standard
/// base64 config lines + Subscription-Userinfo header.
pub async fn public_sub(
    State(state): State<AppState>, Path(token): Path<String>,
    Query(q): Query<SubQuery>, headers: HeaderMap,
) -> Result<Response, ApiError>
{
    let pool = state.pool().await;
    let user = user_by_token(&pool, &token).await?;
    let status = user["status"].as_str().unwrap_or("active");
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    if wants_html(accept, q.format.as_deref()) {
        // The page renders for every status so the user sees why.
        // Verified Sudoku IS shown here (copyable link + QR like
        // every other config): build_links already withholds it
        // until enabled+verified. Only the base64 format below
        // excludes it (v2rayNG/Xray sudoku is an incompatible
        // finalmask); clash/singbox carry it.
        let links = if status == "active" {
            build_links(&pool, &user).await?
        } else { vec![] };
        let map = settings::get_all(&pool).await;
        let geo = geo::from_map(&map);
        let mut resp = render_sub_page(&user, &links, &geo, &token).into_response();
        resp.headers_mut().insert(header::CONTENT_TYPE,
            "text/html; charset=utf-8".parse().unwrap());
        resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        return Ok(resp);
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok())
        .map(|s| s.split(':').next().unwrap_or(s).to_string());
    if status != "active" {
        let mut resp = (StatusCode::FORBIDDEN,
            format!("subscription {status}")).into_response();
        add_sub_headers(&mut resp, &user, &token, host.as_deref());
        return Ok(resp);
    }
    let links = build_links(&pool, &user).await?;
    // ?format=clash -> Mihomo YAML, ?format=singbox -> sing-box JSON
    // profile; default stays the base64 link list every other
    // client imports. All carry the smart headers above.
    let (body, ctype) = match q.format.as_deref() {
        Some("clash") => (crate::subformats::clash_yaml(
            &crate::subformats::parse_links(&links)), "text/yaml; charset=utf-8"),
        Some("singbox") | Some("sing-box") => (serde_json::to_string(
            &crate::subformats::singbox_json(
                &crate::subformats::parse_links(&links))).unwrap_or_default(),
            "application/json; charset=utf-8"),
        // Base64 v2ray format NEVER carries Sudoku (v2rayNG/Xray
        // sudoku is an incompatible finalmask); clash/singbox above do.
        _ => (B64.encode(links.iter().filter(|(proto, _)| proto != "sudoku")
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>().join("\n")), "text/plain; charset=utf-8"),
    };
    let mut resp = body.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, ctype.parse().unwrap());
    add_sub_headers(&mut resp, &user, &token, host.as_deref());
    Ok(resp)
}


/// GET /sub/:token/wireguard.conf — standard WireGuard client file for
/// this user. Same token auth as the subscription page; only this
/// user's own credential, only while the account is active.
pub async fn public_wireguard_conf(
    state: State<AppState>, token: Path<String>,
) -> Result<Response, ApiError> { public_wg_conf(state, token, false).await }

pub async fn public_amneziawg_conf(
    state: State<AppState>, token: Path<String>,
) -> Result<Response, ApiError> { public_wg_conf(state, token, true).await }

/// Download filename for a WG/AWG .conf. The AmneziaWG file MUST
/// be distinguishable from the plain WireGuard one: both used to
/// download as azarakhsh-<user>.conf, so the second download
/// overwrote/confused the first and users imported the AWG file
/// into plain WireGuard (or vice versa) and it silently failed.
fn wg_conf_filename(username: &str, awg: bool) -> String {
    let safe_name: String = username.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            c
        } else { '-' })
        .collect();
    let safe_name = if safe_name.is_empty() { "user" } else { &safe_name };
    if awg {
        format!("azarakhsh-{safe_name}-amneziawg.conf")
    } else {
        format!("azarakhsh-{safe_name}.conf")
    }
}

/// Validate everything a WG/AWG client .conf embeds, so a broken
/// setup returns an error instead of a downloadable file that can
/// never connect (empty PublicKey when the server keypair is
/// missing, fallback 10.66.0.2/32 address, example.com endpoint,
/// port 0, AWG port colliding with plain WG, ...).
fn validate_wg_conf(credential: &str, extra: &Value, host: &str,
                    port: i64, wg_server_public: &str,
                    awg: bool, wg_port: i64, awg_port: i64)
    -> Result<(), String>
{
    let valid_key = |k: &str| {
        B64.decode(k.trim()).map(|b| b.len() == 32).unwrap_or(false)
    };
    if !valid_key(credential) {
        return Err("wireguard private key missing/invalid".into());
    }
    if !valid_key(wg_server_public) {
        return Err("wireguard server public key missing/invalid \
                    (server keypair not configured)".into());
    }
    if !extra.is_object() {
        return Err("wireguard extra_json is not an object".into());
    }
    let addr = extra.get("address").and_then(|v| v.as_str())
        .unwrap_or("").trim();
    let ip: std::net::Ipv4Addr = addr.strip_suffix("/32")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!(
            "wireguard address {addr:?} is not a valid IPv4 /32"))?;
    let o = ip.octets();
    if o[0] != 10 || o[1] != 66
        || ip == std::net::Ipv4Addr::new(10, 66, 0, 0)
        || ip == std::net::Ipv4Addr::new(10, 66, 0, 1)
        || ip == std::net::Ipv4Addr::new(10, 66, 255, 255) {
        return Err(format!(
            "wireguard address {addr} outside usable peer range"));
    }
    let host = host.trim();
    if host.is_empty() || host == "example.com"
        || host.chars().any(|c| c.is_whitespace() || c == ':' || c == '/') {
        return Err("wireguard endpoint host not configured".into());
    }
    if !(1..=65535).contains(&port) {
        return Err(format!("wireguard endpoint port {port} invalid"));
    }
    if awg {
        if !(1..=65535).contains(&awg_port) {
            return Err(format!("amneziawg port {awg_port} invalid"));
        }
        if awg_port == wg_port {
            return Err("amneziawg port collides with plain \
                        wireguard port".into());
        }
    }
    Ok(())
}

async fn public_wg_conf(
    State(state): State<AppState>, Path(token): Path<String>, awg: bool,
) -> Result<Response, ApiError> {
    let pool = state.pool().await;
    let user = user_by_token(&pool, &token).await?;
    if user["status"].as_str() != Some("active") {
        return Err(ApiError::not_found("subscription not found"));
    }
    let map = settings::get_all(&pool).await;
    let ps = settings::protocol_settings(&map, "wireguard");
    if !ps.enabled {
        return Err(ApiError::not_found("wireguard not enabled"));
    }
    let row = sqlx::query(
        "SELECT credential,extra_json FROM user_protocols \
         WHERE user_id=? AND protocol='wireguard' AND enabled=1")
        .bind(user["id"].as_i64().unwrap_or(0))
        .fetch_optional(&pool).await?
        .ok_or_else(|| ApiError::not_found("wireguard not enabled"))?;
    if awg && !ps.awg_enabled {
        return Err(ApiError::not_found("amneziawg not enabled"));
    }
    // Same direct-host rule as build_links for both WG and AWG:
    // host IP / own domain, never the go.altare proxy domain.
    let front = crate::inbounds::effective_front_domain_from_map(&map);
    let global = map.get("host").cloned()
        .unwrap_or_else(|| "example.com".into());
    let entry_ip = map.get("entry_public_ip").cloned()
        .unwrap_or_default();
    let host = protocols::direct_endpoint_host(
        &ps.host, &global, &front, &entry_ip);
    let wg_pub = wg_server_public(&pool).await?;
    let credential = secrets::decrypt_secret(&row.get::<String, _>("credential"))
        .map_err(|e| ApiError::internal(format!("wireguard credential: {e}")))?;
    let extra: Value = serde_json::from_str(&row.get::<String, _>("extra_json"))
        .map_err(|e| ApiError::internal(
            format!("corrupt extra_json for wireguard: {e}")))?;
    // Error instead of a broken .conf download.
    validate_wg_conf(&credential, &extra, &host,
        if awg { ps.awg_port } else { ps.port }, &wg_pub,
        awg, ps.port, ps.awg_port)
        .map_err(|e| ApiError::internal(
            format!("wireguard config not ready: {e}")))?;
    let ctx = protocols::LinkCtx { host: &host,
        port: if awg { ps.awg_port } else { ps.port }, name: "",
        wg_server_public: &wg_pub, transport: "", security: "", path: &ps.path,
        sni: "", insecure: false, pinned_ca256: "", mtu: ps.mtu, keepalive: ps.keepalive,
        dns: &ps.dns, up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: ps.wg_ws, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
    let conf = if awg {
        protocols::amneziawg_client_config(&credential, &extra, &ctx)
    } else {
        protocols::wireguard_client_config(&credential, &extra, &ctx)
    };
    let filename = wg_conf_filename(
        user["username"].as_str().unwrap_or("user"), awg);
    let mut resp = conf.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE,
        "text/plain; charset=utf-8".parse().unwrap());
    resp.headers_mut().insert(header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{filename}\"").parse().unwrap());
    resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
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
    let map = settings::get_all(&pool).await;
    let geo = geo::from_map(&map);
    let active_configs = if user["status"].as_str() == Some("active") {
        build_links(&pool, &user).await.map(|l| l.len()).unwrap_or(0)
    } else { 0 };
    let expires = user["expires_at"].as_i64();
    Ok(Json(json!({
        "username": user["username"], "status": user["status"], "enabled": user["enabled"],
        "upload_bytes": user["upload_bytes"], "download_bytes": user["download_bytes"],
        "used_bytes": used, "total_bytes": total,
        "remaining_bytes": if total > 0 { (total - used).max(0) } else { 0 },
        "unlimited": total == 0,
        "created_at": user["created_at"],
        "start_at": user["start_at"],
        "device_limit": user["device_limit"],
        "expiry_message": user["expiry_message"],
        "expires_at": user["expires_at"],
        "days_left": expires.filter(|e| *e > 0)
            .map(|e| ((e - now()).max(0) as f64 / 86_400.0).ceil() as i64),
        "active_configs": active_configs,
        "initial_bytes": total,
        "server_country": geo.display_country(),
        "server_country_code": geo.country_code,
        "server_flag": geo.flag(),
        "geo": geo.to_json(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_page_amneziawg_conf_download_and_guidance() {
        let user = json!({"username": "alice", "status": "active",
            "used_bytes": 0, "volume_limit_bytes": 0,
            "upload_bytes": 0, "download_bytes": 0});
        let geo = geo::GeoInfo { country_code: String::new(),
            country_name: String::new(), city: String::new(),
            source: String::new(), checked_at: 0, manual: false,
            ip: String::new() };
        let links = vec![
            ("wireguard".to_string(), "wireguard://x".to_string()),
            ("amneziawg".to_string(), "amneziawg://x".to_string()),
        ];
        let page = render_sub_page(&user, &links, &geo, "tok123");
        assert!(page.contains(
            r#"href="/sub/tok123/wireguard.conf""#), "wg conf button");
        assert!(page.contains(
            r#"href="/sub/tok123/amneziawg.conf""#), "awg conf button");
        assert!(page.contains("دانلود فایل AmneziaWG"), "awg label");
        // Guidance: official app imports the .conf file.
        assert!(page.contains("برنامه رسمی"), "official app guidance");
        assert!(page.contains("Import"), "import guidance");
        // No token -> no download buttons at all.
        let page = render_sub_page(&user, &links, &geo, "");
        assert!(!page.contains("amneziawg.conf"), "no token, no awg dl");
        assert!(!page.contains("wireguard.conf"), "no token, no wg dl");
    }

    #[test]
    fn wg_and_awg_conf_filenames_are_distinct() {
        assert_eq!(wg_conf_filename("alice", false),
                   "azarakhsh-alice.conf");
        assert_eq!(wg_conf_filename("alice", true),
                   "azarakhsh-alice-amneziawg.conf");
        assert_ne!(wg_conf_filename("alice", false),
                   wg_conf_filename("alice", true));
        // Unsafe username characters are sanitised in both.
        assert_eq!(wg_conf_filename("a b/c", true),
                   "azarakhsh-a-b-c-amneziawg.conf");
        assert_eq!(wg_conf_filename("", false), "azarakhsh-user.conf");
    }

    #[test]
    fn wg_conf_validation_errors_instead_of_broken_file() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let extra = json!({"address": "10.66.0.8/32",
                           "public_key": key});
        // Valid WG and AWG setups pass.
        assert!(validate_wg_conf(key, &extra, "vpn.example.com",
            25235, key, false, 25235, 25404).is_ok());
        assert!(validate_wg_conf(key, &extra, "203.0.113.7",
            25404, key, true, 25235, 25404).is_ok());
        // Each broken input is an error, never a broken download.
        for (cred, extra, host, port, pubkey, awg, wg, awg_port) in [
            ("", extra.clone(), "vpn.example.com", 25235, key,
             false, 25235, 25404),                       // no private key
            (key, extra.clone(), "vpn.example.com", 25235, "",
             false, 25235, 25404),                       // no server key
            (key, json!({}), "vpn.example.com", 25235, key,
             false, 25235, 25404),                       // no address
            (key, json!({"address": "10.66.0.1/32"}),
             "vpn.example.com", 25235, key,
             false, 25235, 25404),                       // server address
            (key, extra.clone(), "example.com", 25235, key,
             false, 25235, 25404),                       // placeholder host
            (key, extra.clone(), "", 25235, key,
             false, 25235, 25404),                       // empty host
            (key, extra.clone(), "vpn.example.com", 0, key,
             false, 0, 25404),                           // port 0
            (key, extra.clone(), "vpn.example.com", 25235, key,
             true, 25235, 25235),                        // AWG/WG collision
        ] {
            assert!(validate_wg_conf(cred, &extra, host, port, pubkey,
                awg, wg, awg_port).is_err(),
                "must reject: cred={cred:?} host={host:?} port={port}");
        }
    }
}
