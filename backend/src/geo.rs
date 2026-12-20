//! Server GeoIP country detection + config naming.
//!
//! Country is detected from the server's public IP via a GeoIP HTTP lookup
//! and cached in the settings table (`geo_*` keys). It is NEVER guessed
//! from the hostname: when no lookup has succeeded (or none was run yet)
//! the country is reported as Unknown (🌐). An admin manual override
//! (`geo_manual=1`) wins over detection and detection will not overwrite
//! it unless explicitly forced.
use crate::{audit, auth::AdminCtx, now, settings, ApiError, ApiResult, AppState};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

/// Flag emoji from an ISO 3166-1 alpha-2 country code (regional indicators).
/// Returns 🌐 for anything that is not exactly two ASCII letters.
pub fn flag_emoji(code: &str) -> String {
    let code = code.trim().to_ascii_uppercase();
    let bytes = code.as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(|b| b.is_ascii_alphabetic()) {
        return "🌐".to_string();
    }
    bytes.iter()
        .map(|b| char::from_u32(0x1F1E6 + (*b - b'A') as u32).unwrap_or('🌐'))
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub city: String,
    pub source: String, // "geoip" | "manual" | "" (unknown)
    pub checked_at: i64,
    pub manual: bool,
    pub ip: String,
}

impl GeoInfo {
    pub fn known(&self) -> bool {
        self.country_code.len() == 2 && !self.country_name.is_empty()
    }
    pub fn flag(&self) -> String {
        if self.known() { flag_emoji(&self.country_code) } else { "🌐".to_string() }
    }
    pub fn display_country(&self) -> &str {
        if self.known() { &self.country_name } else { "Unknown" }
    }
    pub fn to_json(&self) -> Value {
        json!({
            "country_code": self.country_code,
            "country_name": if self.known() { self.country_name.clone() } else { "Unknown".into() },
            "city": self.city,
            "flag": self.flag(),
            "source": if self.known() { self.source.clone() } else { "unknown".into() },
            "status": if self.known() { "detected" } else { "unknown" },
            "checked_at": self.checked_at,
            "manual": self.manual,
            "ip": self.ip,
        })
    }
}

pub fn from_map(map: &HashMap<String, String>) -> GeoInfo {
    let get = |k: &str| map.get(k).cloned().unwrap_or_default();
    GeoInfo {
        country_code: get("geo_country_code").to_ascii_uppercase(),
        country_name: get("geo_country_name"),
        city: get("geo_city"),
        source: get("geo_source"),
        checked_at: get("geo_checked_at").parse().unwrap_or(0),
        manual: get("geo_manual") == "1",
        ip: get("geo_ip"),
    }
}

/// Uniform config display name for every protocol:
/// "<flag> <Country> | <PROTOCOL>" (🌐 Unknown when not detected).
pub fn config_name(geo: &GeoInfo, protocol: &str) -> String {
    let proto = match protocol {
        "vless" => "VLESS", "vmess" => "VMess", "trojan" => "Trojan",
        "shadowsocks" => "Shadowsocks", "hysteria2" => "Hysteria2",
        "wireguard" => "WireGuard", "mtproto" => "MTProto", "openvpn" => "OpenVPN",
        other => other,
    };
    format!("{} {} | {}", geo.flag(), geo.display_country(), proto)
}

/// Parse an ipwho.is response: {success, country_code, country, city}.
pub fn parse_ipwho(v: &Value) -> Option<(String, String, String)> {
    if v.get("success").and_then(|x| x.as_bool()) == Some(false) { return None; }
    let code = v.get("country_code")?.as_str()?.trim().to_ascii_uppercase();
    let name = v.get("country")?.as_str()?.trim().to_string();
    if code.len() != 2 || name.is_empty() { return None; }
    let city = v.get("city").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    Some((code, name, city))
}

/// Parse an ipapi.co response: {country_code, country_name, city}.
pub fn parse_ipapi(v: &Value) -> Option<(String, String, String)> {
    if v.get("error").and_then(|x| x.as_bool()) == Some(true) { return None; }
    let code = v.get("country_code")?.as_str()?.trim().to_ascii_uppercase();
    let name = v.get("country_name")?.as_str()?.trim().to_string();
    if code.len() != 2 || name.is_empty() { return None; }
    let city = v.get("city").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    Some((code, name, city))
}

async fn lookup_ip(ip: &str) -> Result<(String, String, String), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("vireon-panel")
        .build().map_err(|e| e.to_string())?;
    // Primary: ipwho.is; fallback: ipapi.co. Both HTTPS, 5s timeout each.
    let attempts: [(&str, fn(&Value) -> Option<(String, String, String)>); 2] = [
        (&format!("https://ipwho.is/{ip}"), parse_ipwho),
        (&format!("https://ipapi.co/{ip}/json/"), parse_ipapi),
    ];
    let mut last_err = String::new();
    for (url, parse) in attempts {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<Value>().await {
                    Ok(v) => {
                        if let Some(found) = parse(&v) { return Ok(found); }
                        last_err = "geoip response had no country".into();
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
            Ok(resp) => last_err = format!("geoip http {}", resp.status()),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

/// Resolve the configured server host to an IP (itself if already an IP).
async fn resolve_host_ip(host: &str) -> Result<String, String> {
    if let Ok(ip) = host.parse::<IpAddr>() { return Ok(ip.to_string()); }
    let addrs = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, 443u16)),
    ).await.map_err(|_| "dns resolve timeout".to_string())?
        .map_err(|e| format!("dns resolve failed: {e}"))?;
    // Prefer IPv4 for GeoIP stability.
    let mut first: Option<IpAddr> = None;
    for a in addrs {
        if a.is_ipv4() { return Ok(a.ip().to_string()); }
        if first.is_none() { first = Some(a.ip()); }
    }
    first.map(|ip| ip.to_string()).ok_or_else(|| "dns resolve returned no addresses".into())
}

async fn store(pool: &SqlitePool, geo: &GeoInfo) -> Result<(), sqlx::Error> {
    for (k, v) in [
        ("geo_country_code", geo.country_code.as_str()),
        ("geo_country_name", geo.country_name.as_str()),
        ("geo_city", geo.city.as_str()),
        ("geo_source", geo.source.as_str()),
        ("geo_ip", geo.ip.as_str()),
    ] {
        settings::set(pool, k, v).await?;
    }
    settings::set(pool, "geo_checked_at", &geo.checked_at.to_string()).await?;
    settings::set(pool, "geo_manual", if geo.manual { "1" } else { "0" }).await?;
    Ok(())
}

#[derive(Deserialize, Default)]
pub struct DetectBody {
    /// Overwrite even a manual override.
    pub force: Option<bool>,
}

/// POST /api/server/geo/detect (auth+CSRF) — detect country from the
/// public IP of the configured server host and cache it in settings.
/// On lookup failure the cached value is left untouched and the response
/// reports status "unknown"/the previous value with the error reason;
/// country is never guessed from the hostname.
pub async fn detect(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
    body: Option<Json<DetectBody>>,
) -> ApiResult<Json<Value>> {
    let force = body.and_then(|Json(b)| b.force).unwrap_or(false);
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let current = from_map(&map);
    if current.manual && current.known() && !force {
        return Ok(Json(json!({"geo": current.to_json(), "skipped": "manual_override"})));
    }
    let host = map.get("host").cloned().unwrap_or_default();
    if host.is_empty() || host == "example.com" {
        return Err(ApiError::bad("server host is not configured yet"));
    }
    let ip = resolve_host_ip(&host).await.map_err(ApiError::bad)?;
    match lookup_ip(&ip).await {
        Ok((code, name, city)) => {
            let geo = GeoInfo {
                country_code: code, country_name: name, city,
                source: "geoip".into(), checked_at: now(), manual: false, ip,
            };
            store(&pool, &geo).await?;
            audit::log(&pool, Some(ctx.admin_id), "server.geo_detect", &geo.country_code, "").await;
            Ok(Json(json!({"geo": geo.to_json()})))
        }
        Err(e) => Ok(Json(json!({
            "geo": current.to_json(),
            "error": format!("geoip lookup failed: {e}"),
        }))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flag_from_code() {
        assert_eq!(flag_emoji("CZ"), "🇨🇿");
        assert_eq!(flag_emoji("nl"), "🇳🇱");
        assert_eq!(flag_emoji(""), "🌐");
        assert_eq!(flag_emoji("CZE"), "🌐");
        assert_eq!(flag_emoji("1A"), "🌐");
    }
    #[test]
    fn naming_known_and_unknown() {
        let geo = GeoInfo { country_code: "CZ".into(), country_name: "Czechia".into(),
            city: "Prague".into(), source: "geoip".into(), checked_at: 1, manual: false,
            ip: "195.63.225.54".into() };
        assert_eq!(config_name(&geo, "vless"), "🇨🇿 Czechia | VLESS");
        assert_eq!(config_name(&geo, "hysteria2"), "🇨🇿 Czechia | Hysteria2");
        let unknown = GeoInfo::default();
        assert_eq!(config_name(&unknown, "trojan"), "🌐 Unknown | Trojan");
        assert_eq!(unknown.to_json()["status"], "unknown");
    }
    #[test]
    fn geoip_response_parsing() {
        let v = json!({"success": true, "country_code": "CZ", "country": "Czechia", "city": "Prague"});
        assert_eq!(parse_ipwho(&v), Some(("CZ".into(), "Czechia".into(), "Prague".into())));
        assert_eq!(parse_ipwho(&json!({"success": false})), None);
        let v = json!({"country_code": "DE", "country_name": "Germany", "city": "Berlin"});
        assert_eq!(parse_ipapi(&v), Some(("DE".into(), "Germany".into(), "Berlin".into())));
        assert_eq!(parse_ipapi(&json!({"error": true, "reason": "RateLimited"})), None);
        // Hostname-looking payloads without a real code never parse.
        assert_eq!(parse_ipwho(&json!({"country": "Netherlands"})), None);
    }
}
