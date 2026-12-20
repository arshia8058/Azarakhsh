use crate::{audit, auth::AdminCtx, protocols::{service_for, PROTOCOLS}, ApiError, ApiResult};
use axum::{extract::State, Extension, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

pub fn default_port(p: &str) -> i64 {
    match p {
        "vless" => 443, "vmess" => 8443, "trojan" => 8444, "shadowsocks" => 8388,
        "hysteria2" => 8445, "wireguard" => 51820, "mtproto" => 8446, _ => 443,
    }
}
pub fn default_transport(p: &str) -> &'static str {
    match p { "hysteria2" | "wireguard" => "udp", _ => "tcp" }
}
pub fn default_security(p: &str) -> &'static str {
    match p { "vless" | "vmess" | "trojan" | "hysteria2" => "tls", _ => "none" }
}

/// Per-protocol panel settings, persisted in the `settings` table:
/// `port_<p>` (pre-existing key), `proto_<p>_enabled|transport|security|path|host`.
#[derive(Debug, Clone)]
pub struct ProtocolSettings {
    pub enabled: bool,
    pub port: i64,
    pub transport: String,
    pub security: String,
    pub path: String,
    /// Per-protocol host override; empty = use the global `host` setting.
    pub host: String,
    /// TLS SNI override (mainly Hysteria2: cert CN may differ from host IP).
    pub sni: String,
    /// Skip TLS verification in client link (Hysteria2 self-signed cert).
    /// Defaults to true for hysteria2 (self-signed is the default core
    /// cert); set proto_hysteria2_insecure=0 when a real cert is used.
    pub insecure: bool,
}

pub fn protocol_settings(map: &HashMap<String, String>, p: &str) -> ProtocolSettings {
    let get = |k: String| map.get(&k).cloned().unwrap_or_default();
    ProtocolSettings {
        enabled: map.get(&format!("proto_{p}_enabled")).map(|v| v != "0").unwrap_or(true),
        port: map.get(&format!("port_{p}")).and_then(|s| s.parse().ok())
            .unwrap_or_else(|| default_port(p)),
        transport: {
            let v = get(format!("proto_{p}_transport"));
            if v.is_empty() { default_transport(p).to_string() } else { v }
        },
        security: {
            let v = get(format!("proto_{p}_security"));
            if v.is_empty() { default_security(p).to_string() } else { v }
        },
        path: get(format!("proto_{p}_path")),
        host: get(format!("proto_{p}_host")),
        sni: get(format!("proto_{p}_sni")),
        insecure: match map.get(&format!("proto_{p}_insecure")).map(|v| v.as_str()) {
            Some("1") | Some("true") => true,
            Some(_) => false,
            None => p == "hysteria2",
        },
    }
}

/// Frontend-shaped protocol object (also keeps the legacy name/port fields).
pub fn protocol_json(map: &HashMap<String, String>, p: &str) -> serde_json::Value {
    let s = protocol_settings(map, p);
    serde_json::json!({
        "id": p,
        "name": p,
        "enabled": s.enabled,
        "status": if s.enabled { "enabled" } else { "disabled" },
        "port": s.port,
        "service": service_for(p),
        "engine": if p == "mtproto" { "mtproto" } else { "sing-box" },
        "settings": {
            "port": s.port,
            "transport": s.transport,
            "security": s.security,
            "path": s.path,
            "host": s.host,
            "sni": s.sni,
            "insecure": s.insecure,
        },
    })
}

pub async fn ensure_defaults(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut defaults: Vec<(String, String)> = vec![
        ("host".into(), "example.com".into()),
        ("telegram_token".into(), "".into()),
        ("telegram_chat_id".into(), "".into()),
        ("language".into(), "fa".into()),
    ];
    for p in PROTOCOLS { defaults.push((format!("port_{p}"), default_port(p).to_string())); }
    for (k, v) in defaults {
        sqlx::query("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)")
            .bind(k).bind(v).execute(pool).await?;
    }
    // WireGuard server keypair (private key stays server-side, never via API)
    let exists: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key='wg_server_private'")
        .fetch_optional(pool).await?;
    if exists.is_none() {
        let secret = x25519_dalek::StaticSecret::from(crate::random_bytes(32).try_into().unwrap_or([0u8;32]));
        sqlx::query("INSERT OR IGNORE INTO settings(key,value) VALUES('wg_server_private',?)")
            .bind(B64.encode(secret.to_bytes())).execute(pool).await?;
    }
    Ok(())
}

pub async fn get_all(pool: &SqlitePool) -> HashMap<String, String> {
    let rows = sqlx::query("SELECT key,value FROM settings").fetch_all(pool).await.unwrap_or_default();
    rows.iter().map(|r| (r.get::<String,_>("key"), r.get::<String,_>("value"))).collect()
}
pub async fn get(pool: &SqlitePool, key: &str) -> String {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key=?")
        .bind(key).fetch_optional(pool).await.ok().flatten().unwrap_or_default()
}
pub async fn set(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(key).bind(value).execute(pool).await?;
    Ok(())
}
/// Seed a setting only when absent (used for panel_port from config on
/// serve/migrate, so the settings page shows the installed port).
pub async fn set_if_absent(pool: &SqlitePool, key: &str, value: &str) {
    let _ = sqlx::query("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)")
        .bind(key).bind(value).execute(pool).await;
}

pub fn mask(secret: &str) -> String {
    if secret.is_empty() { return String::new(); }
    let tail: String = secret.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("••••{tail}")
}

pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253
        && !h.contains(char::is_whitespace) && !h.contains('/') && !h.contains(':')
}

/// Public settings view. The telegram token itself is never returned —
/// only a masked hint plus `telegram_token_configured`.
/// `fallback_panel_port` is the port this process actually serves on,
/// used until a `panel_port` setting has been stored.
pub fn public_view(map: &HashMap<String, String>, fallback_panel_port: u16) -> serde_json::Value {
    let mut ports = serde_json::Map::new();
    let mut flat = serde_json::Map::new();
    for p in PROTOCOLS {
        let v = map.get(&format!("port_{p}")).and_then(|s| s.parse::<i64>().ok()).unwrap_or(default_port(p));
        ports.insert(p.to_string(), serde_json::json!(v));
        flat.insert(format!("{p}_port"), serde_json::json!(v));
    }
    let host = map.get("host").cloned().unwrap_or_else(|| "example.com".into());
    let token_set = !map.get("telegram_token").map(|s| s.is_empty()).unwrap_or(true);
    let panel_port = map.get("panel_port").and_then(|s| s.parse::<i64>().ok())
        .filter(|p| (1..=65535).contains(p)).unwrap_or(fallback_panel_port as i64);
    let mut view = serde_json::json!({
        "host": host,
        "server_host": host,
        "panel_port": panel_port,
        "language": map.get("language").cloned().unwrap_or_else(|| "fa".into()),
        "ports": ports,
        "telegram_token": mask(map.get("telegram_token").map(|s| s.as_str()).unwrap_or("")),
        "telegram_token_set": token_set,
        "telegram_token_configured": token_set,
        "telegram_chat_id": map.get("telegram_chat_id").cloned().unwrap_or_default(),
    });
    for (k, v) in flat { view[k] = v; }
    let geo = crate::geo::from_map(map);
    view["geo"] = geo.to_json();
    view["geo_country_code"] = serde_json::json!(geo.country_code);
    view["geo_country_name"] = serde_json::json!(geo.display_country());
    view["geo_city"] = serde_json::json!(geo.city);
    view["geo_flag"] = serde_json::json!(geo.flag());
    view["geo_manual"] = serde_json::json!(geo.manual);
    view
}

pub async fn get_settings(State(state): State<crate::AppState>) -> ApiResult<Json<serde_json::Value>> {
    let pool = state.pool().await;
    Ok(Json(public_view(&get_all(&pool).await, state.panel_port)))
}

#[derive(Deserialize, Default)]
pub struct UpdateSettings {
    pub host: Option<String>,
    pub server_host: Option<String>,
    pub panel_port: Option<i64>,
    pub language: Option<String>,
    pub ports: Option<HashMap<String, i64>>,
    // Flat per-protocol ports as sent by the frontend settings page.
    pub vless_port: Option<i64>,
    pub vmess_port: Option<i64>,
    pub trojan_port: Option<i64>,
    pub shadowsocks_port: Option<i64>,
    pub hysteria2_port: Option<i64>,
    pub wireguard_port: Option<i64>,
    pub mtproto_port: Option<i64>,
    /// omit = keep, "" = clear, non-empty = set
    pub telegram_token: Option<String>,
    pub telegram_bot_token: Option<String>,
    pub telegram_chat_id: Option<String>,
    /// Manual GeoIP override (admin-corrected country). Setting a valid
    /// code+name marks geo_manual=1; geo_manual=false clears the override
    /// so detection can run again.
    pub geo_country_code: Option<String>,
    pub geo_country_name: Option<String>,
    pub geo_city: Option<String>,
    pub geo_manual: Option<bool>,
}

pub async fn update_settings(
    State(state): State<crate::AppState>, Extension(ctx): Extension<AdminCtx>,
    Json(body): Json<UpdateSettings>,
) -> ApiResult<Json<serde_json::Value>> {
    let pool = state.pool().await;
    if let Some(host) = body.server_host.as_ref().or(body.host.as_ref()) {
        let h = host.trim();
        if !valid_host(h) { return Err(ApiError::bad("invalid host")); }
        set(&pool, "host", h).await?;
    }
    if let Some(port) = body.panel_port {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("panel_port out of range")); }
        // Stored only: takes effect on restart when config/env does not
        // pin the port (see README). The running listener is not rebound.
        set(&pool, "panel_port", &port.to_string()).await?;
    }
    if let Some(lang) = &body.language {
        let l = lang.trim();
        if l.is_empty() || l.len() > 8 || !l.chars().all(|c| c.is_ascii_alphabetic() || c == '-') {
            return Err(ApiError::bad("invalid language"));
        }
        set(&pool, "language", l).await?;
    }
    let mut port_updates: Vec<(&str, i64)> = vec![];
    if let Some(ports) = &body.ports {
        for (p, port) in ports {
            let proto = PROTOCOLS.iter().find(|x| *x == p)
                .ok_or_else(|| ApiError::bad(format!("unknown protocol {p}")))?;
            port_updates.push((proto, *port));
        }
    }
    for (proto, port) in [
        ("vless", body.vless_port), ("vmess", body.vmess_port),
        ("trojan", body.trojan_port), ("shadowsocks", body.shadowsocks_port),
        ("hysteria2", body.hysteria2_port), ("wireguard", body.wireguard_port),
        ("mtproto", body.mtproto_port),
    ] {
        if let Some(port) = port { port_updates.push((proto, port)); }
    }
    for (proto, port) in port_updates {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
        set(&pool, &format!("port_{proto}"), &port.to_string()).await?;
    }
    if let Some(t) = body.telegram_bot_token.as_ref().or(body.telegram_token.as_ref()) {
        // Ignore masked echo-backs from the UI
        if !t.starts_with('•') { set(&pool, "telegram_token", t.trim()).await?; }
    }
    if let Some(c) = &body.telegram_chat_id { set(&pool, "telegram_chat_id", c.trim()).await?; }
    if body.geo_country_code.is_some() || body.geo_country_name.is_some()
        || body.geo_city.is_some() || body.geo_manual.is_some() {
        let code = body.geo_country_code.as_deref().unwrap_or("").trim().to_ascii_uppercase();
        let name = body.geo_country_name.as_deref().unwrap_or("").trim().to_string();
        let city = body.geo_city.as_deref().unwrap_or("").trim().to_string();
        if body.geo_manual == Some(false) && code.is_empty() && name.is_empty() {
            // Clear override + cached value: back to Unknown until detected.
            for k in ["geo_country_code", "geo_country_name", "geo_city", "geo_source", "geo_ip"] {
                set(&pool, k, "").await?;
            }
            set(&pool, "geo_manual", "0").await?;
            set(&pool, "geo_checked_at", "0").await?;
        } else {
            if code.len() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err(ApiError::bad("geo_country_code must be a 2-letter ISO code"));
            }
            if name.is_empty() || name.len() > 64 || city.len() > 64 {
                return Err(ApiError::bad("geo_country_name is required (max 64 chars)"));
            }
            set(&pool, "geo_country_code", &code).await?;
            set(&pool, "geo_country_name", &name).await?;
            set(&pool, "geo_city", &city).await?;
            set(&pool, "geo_source", "manual").await?;
            set(&pool, "geo_manual", "1").await?;
            set(&pool, "geo_checked_at", &crate::now().to_string()).await?;
        }
    }
    audit::log(&pool, Some(ctx.admin_id), "settings.update", "settings", "").await;
    Ok(Json(public_view(&get_all(&pool).await, state.panel_port)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masking() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("123456:ABCDEF"), "••••CDEF");
        assert!(!mask("123456:ABCDEF").contains("123456"));
    }
    #[test]
    fn public_view_frontend_shape_without_token() {
        let mut map = HashMap::new();
        map.insert("telegram_token".to_string(), "123456:SECRET".to_string());
        let v = public_view(&map, 18080);
        assert_eq!(v["panel_port"], 18080);
        assert_eq!(v["language"], "fa");
        assert_eq!(v["telegram_token_configured"], true);
        assert_eq!(v["server_host"], v["host"]);
        assert_eq!(v["vless_port"], 443);
        assert!(!v.to_string().contains("SECRET"));
    }
    #[test]
    fn protocol_settings_defaults_and_overrides() {
        let s = protocol_settings(&HashMap::new(), "vless");
        assert!(s.enabled && s.port == 443 && s.transport == "tcp" && s.security == "tls");
        let mut map = HashMap::new();
        map.insert("proto_vless_enabled".to_string(), "0".to_string());
        map.insert("port_vless".to_string(), "10443".to_string());
        map.insert("proto_vless_host".to_string(), "cdn.example.com".to_string());
        let s = protocol_settings(&map, "vless");
        assert!(!s.enabled && s.port == 10443 && s.host == "cdn.example.com");
        let j = protocol_json(&map, "vless");
        assert_eq!(j["id"], "vless");
        assert_eq!(j["status"], "disabled");
        assert_eq!(j["settings"]["host"], "cdn.example.com");
    }
}
