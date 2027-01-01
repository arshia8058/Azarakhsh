use crate::{audit, auth::AdminCtx, protocols::{service_for, PROTOCOLS}, ApiError, ApiResult};
use axum::{extract::State, Extension, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// Telegram notification event toggles (Stage 6). Stored as
/// `notify_<event>` = "1"/"0" in settings; default on.
pub const NOTIFY_EVENTS: [&str; 9] = [
    "expiry", "volume", "core", "disk", "ram",
    "backup", "operator", "user_created", "login_failed",
];

pub fn notify_enabled(map: &HashMap<String, String>, event: &str) -> bool {
    map.get(&format!("notify_{event}")).map(|v| v != "0").unwrap_or(true)
}

pub fn default_port(p: &str) -> i64 {
    match p {
        "vless" => 443, "vmess" => 8443, "trojan" => 8444, "shadowsocks" => 8388,
        "hysteria2" => 8445, "wireguard" => 51820, "mtproto" => 8446, "sudoku" => 8447,
        _ => 443,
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
    /// Hysteria2 cert SHA256 fingerprint (64 hex chars, lowercase) for
    /// client cert pinning (`pinnedCA256` in the link). Xray core
    /// 26.2.6+ refuses insecure/self-signed nodes without a pin, so
    /// insecure mode needs this set. Empty = not configured.
    pub pinned_ca256: String,
    /// WireGuard MTU (default 1280: safe on PPPoE/mobile paths; raise
    /// toward 1420 only on clean Ethernet paths).
    pub mtu: i64,
    /// WireGuard PersistentKeepalive seconds (default 25, NAT-friendly).
    pub keepalive: i64,
    /// WireGuard client DNS (default 1.1.1.1).
    pub dns: String,
    /// Hysteria2 bandwidth caps Mbps; 0 = unset (BBR congestion,
    /// lower latency than Brutal overshoot on unknown links).
    pub up_mbps: i64,
    pub down_mbps: i64,
    /// Hysteria2 salamander obfs password (Iran/DPI optimization:
    /// obfuscates QUIC so DPI cannot fingerprint/block it by SNI/ALPN).
    /// Empty = obfs off. Must match the core inbound obfs password.
    pub obfs_password: String,
    /// WireGuard-over-WebSocket tunnel option (Iran optimization):
    /// plain WG UDP is fingerprintable/blocked on some ISPs; when on,
    /// WG packets ride a WSS tunnel (wstunnel/udp2raw style) to the
    /// panel domain. Requires the matching server-side WS endpoint.
    pub wg_ws: bool,
    /// AmneziaWG obfuscated WireGuard variant (Iran optimization):
    /// same keys/peers as plain WireGuard, served by the amneziawg-go
    /// sidecar on `awg_port` (UDP) with junk/padding/magic-header
    /// obfuscation so carrier DPI cannot fingerprint the handshake.
    /// Plain WireGuard stays enabled alongside it.
    pub awg_enabled: bool,
    /// AmneziaWG UDP listen port. On Altare reuse an allocated port
    /// whose UDP side is free (e.g. the direct-Shadowsocks TCP port).
    pub awg_port: i64,
    /// MTProto SHARED secret (32 hex) for the non-sponsor group on the
    /// telemt core; sponsor channels carry their own group secrets
    /// (see docs/PROTOCOLS.md). Encrypted at rest, never returned
    /// via protocol_json.
    pub mtproto_secret: String,
    /// Sponsor-channel adtag from @MTProxybot (32 hex); empty = off.
    pub adtag: String,
    /// Sponsor channel display name/@username shown in panel only;
    /// Telegram shows the channel bound to the adtag by MTProxybot.
    pub sponsor_channel: String,
    /// MTProto split instance: FakeTLS SNI for the DIRECT (non-sponsor)
    /// telemt instance. Empty = panel default distinct from the sponsor
    /// SNI (see sponsor::effective_direct_sni). nginx stream routes by
    /// this SNI to the direct instance loopback port.
    pub mtproto_direct_sni: String,
    /// MTProto split instance: loopback listen port of the direct
    /// telemt instance (default 10005). The public/front port stays
    /// port_mtproto for both instances; only SNI differs in links.
    pub mtproto_direct_port: i64,
    /// Optional telemt middle_proxy_pool_size for the sponsor (ME)
    /// instance; 0 = omit (telemt default). Deploy-time A/B knob only:
    /// upstream documents it as a non-enforcing compatibility input,
    /// so it may change nothing observable.
    pub mtproto_middle_pool_size: i64,
    /// Sudoku (independent SUDOKU-ASCII sidecar, NOT sing-box/Xray):
    /// httpmask mode legacy|stream|poll|ws|auto|off.
    pub sudoku_httpmask_mode: String,
    /// Sudoku verified gate: set by admin ONLY after a real phone
    /// test. Subscription links are emitted only when the protocol
    /// is enabled AND this is true (default off, experimental).
    pub sudoku_verified: bool,
    /// Sudoku packed downlink (enable_pure_downlink=false): download
    /// uses the official 6-bit packed form (~1.33x wire) instead of
    /// pure Sudoku encoding (~4x wire). Default ON for speed; both
    /// ends must match, so server config, sudoku:// link (x:true),
    /// Clash and sing-box entries all derive from this one setting.
    /// Turn OFF only if a client ignores the link's x flag.
    pub sudoku_packed_downlink: bool,
    /// Sudoku master PUBLIC key (64 hex) shown in panel; the master
    /// private key is encrypted in settings and never returned.
    pub sudoku_master_public: String,
    pub sudoku_configured: bool,
    /// Hysteria2 verified gate (re-added gated like Sudoku): set by
    /// admin ONLY after a real phone test. Default off; links are
    /// withheld from subscriptions until enabled AND verified.
    pub hysteria2_verified: bool,
    /// Hysteria2 core TLS cert/key paths on the server. Empty =
    /// generic defaults (/etc/vireon/cert.pem, /etc/vireon/key.pem);
    /// a deployment sets its own persistent paths here.
    pub cert_path: String,
    pub key_path: String,
}

/// Normalize a cert SHA256 fingerprint to 64 lowercase hex chars.
/// Accepts openssl-style colon-separated uppercase; returns None for
/// anything that is not exactly 32 bytes of hex.
pub fn normalize_pinned_ca256(v: &str) -> Option<String> {
    let hex: String = v.trim().chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else { None }
}

pub fn protocol_settings(map: &HashMap<String, String>, p: &str) -> ProtocolSettings {
    let get = |k: String| map.get(&k).cloned().unwrap_or_default();
    ProtocolSettings {
        // Sudoku and Hysteria2 are gated/experimental and default
        // OFF; every other protocol keeps default-on behaviour.
        // NOTE: a legacy proto_hysteria2_enabled=1 row from before
        // the 2026-12-20 removal would re-enable it on upgrade;
        // ensure_defaults seeds 0 only when absent, so deploy must
        // check/reset that row (see docs/altare/README.md).
        enabled: map.get(&format!("proto_{p}_enabled")).map(|v| v != "0")
            .unwrap_or(!matches!(p, "sudoku" | "hysteria2")),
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
        mtu: map.get(&format!("proto_{p}_mtu")).and_then(|s| s.parse().ok())
            .filter(|v| (576..=9000).contains(v)).unwrap_or(1280),
        keepalive: map.get(&format!("proto_{p}_keepalive")).and_then(|s| s.parse().ok())
            .filter(|v| (0..=300).contains(v)).unwrap_or(25),
        dns: { let v = get(format!("proto_{p}_dns"));
            if v.is_empty() { "1.1.1.1".to_string() } else { v } },
        pinned_ca256: normalize_pinned_ca256(&get(format!("proto_{p}_pinned_ca256")))
            .unwrap_or_default(),
        up_mbps: map.get(&format!("proto_{p}_up_mbps")).and_then(|s| s.parse().ok())
            .filter(|v| (0..=10000).contains(v)).unwrap_or(0),
        down_mbps: map.get(&format!("proto_{p}_down_mbps")).and_then(|s| s.parse().ok())
            .filter(|v| (0..=10000).contains(v)).unwrap_or(0),
        // Stored encrypted at rest when a server key is configured;
        // plaintext passes through. Startup verifies decryptability,
        // so a failure here means the key changed/was removed or the
        // row was tampered with after startup — log loudly and treat
        // as unset rather than emitting ciphertext as the password.
        obfs_password: match crate::secrets::decrypt_secret(
            &get(format!("proto_{p}_obfs_password"))) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("obfs password for {p} unavailable: {e}");
                String::new()
            }
        },
        wg_ws: matches!(map.get(&format!("proto_{p}_wg_ws")).map(|v| v.as_str()),
            Some("1") | Some("true")),
        awg_enabled: matches!(map.get(&format!("proto_{p}_awg")).map(|v| v.as_str()),
            Some("1") | Some("true")),
        awg_port: map.get(&format!("proto_{p}_awg_port")).and_then(|s| s.parse().ok())
            .filter(|v| (1..=65535).contains(v)).unwrap_or(51821),
        mtproto_secret: match crate::secrets::decrypt_secret(
            &get(format!("proto_{p}_secret"))) {
            Ok(v) if valid_mtproto_secret(&v) => v.to_ascii_lowercase(),
            Ok(_) => String::new(),
            Err(e) => { tracing::error!("mtproto secret unavailable: {e}"); String::new() }
        },
        adtag: { let v = get(format!("proto_{p}_adtag"));
            if valid_adtag(&v) { v.to_ascii_lowercase() } else { String::new() } },
        sponsor_channel: get(format!("proto_{p}_sponsor_channel")),
        mtproto_direct_sni: get(format!("proto_{p}_direct_sni")),
        mtproto_direct_port: map.get(&format!("proto_{p}_direct_port"))
            .and_then(|s| s.parse().ok())
            .filter(|v| (1..=65535).contains(v)).unwrap_or(10005),
        mtproto_middle_pool_size: map.get(&format!("proto_{p}_middle_pool_size"))
            .and_then(|s| s.parse().ok())
            .filter(|v| (0..=128).contains(v)).unwrap_or(0),
        sudoku_httpmask_mode: {
            let v = get(format!("proto_{p}_httpmask_mode"));
            if crate::protocols::valid_sudoku_httpmask_mode(&v) { v }
            else { "legacy".to_string() }
        },
        sudoku_packed_downlink: !matches!(
            map.get(&format!("proto_{p}_packed_downlink")).map(|v| v.as_str()),
            Some("0") | Some("false")),
        sudoku_verified: matches!(
            map.get(&format!("proto_{p}_verified")).map(|v| v.as_str()),
            Some("1") | Some("true")),
        sudoku_master_public: {
            let v = get("proto_sudoku_master_public".to_string());
            if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                v.to_ascii_lowercase()
            } else { String::new() }
        },
        sudoku_configured: map.get("proto_sudoku_master_private")
            .is_some_and(|v| !v.is_empty()),
        hysteria2_verified: matches!(
            map.get(&format!("proto_{p}_verified")).map(|v| v.as_str()),
            Some("1") | Some("true")) && p == "hysteria2",
        cert_path: get(format!("proto_{p}_cert_path")),
        key_path: get(format!("proto_{p}_key_path")),
    }
}

/// Effective Hysteria2 core cert/key paths (settings override,
/// generic defaults otherwise).
pub fn hysteria2_cert_paths(s: &ProtocolSettings) -> (String, String) {
    (if s.cert_path.trim().is_empty() { "/etc/vireon/cert.pem".into() }
     else { s.cert_path.trim().to_string() },
     if s.key_path.trim().is_empty() { "/etc/vireon/key.pem".into() }
     else { s.key_path.trim().to_string() })
}

/// MTProto core secret: exactly 16 bytes hex (FakeTLS ee… form is
/// built from it + SNI at link/config generation time).
pub fn valid_mtproto_secret(v: &str) -> bool {
    v.len() == 32 && v.chars().all(|c| c.is_ascii_hexdigit())
}
/// @MTProxybot sponsor adtag: 32 hex chars.
pub fn valid_adtag(v: &str) -> bool { valid_mtproto_secret(v) }

/// Frontend-shaped protocol object (also keeps the legacy name/port fields).
pub fn protocol_json(map: &HashMap<String, String>, p: &str) -> serde_json::Value {
    let s = protocol_settings(map, p);
    let mut out = serde_json::json!({
        "id": p,
        "name": p,
        "enabled": s.enabled,
        "status": if s.enabled { "needs_review" } else { "disabled" },
        "port": s.port,
        "service": service_for(p),
        "engine": match p { "mtproto" => "mtproto", "sudoku" => "sudoku-sidecar",
                            _ => "sing-box" },
        "settings": {
            "port": s.port,
            "transport": s.transport,
            "security": s.security,
            "path": s.path,
            "host": s.host,
            "sni": s.sni,
            "insecure": s.insecure,
            "pinned_ca256": s.pinned_ca256,
            "mtu": s.mtu,
            "keepalive": s.keepalive,
            "dns": s.dns,
            "up_mbps": s.up_mbps,
            "down_mbps": s.down_mbps,
            "obfs_password": s.obfs_password,
            "wg_ws": s.wg_ws,
            "awg_enabled": s.awg_enabled,
            "awg_port": s.awg_port,
            "adtag": s.adtag,
            "sponsor_channel": s.sponsor_channel,
            "mtproto_direct_sni": s.mtproto_direct_sni,
            "mtproto_direct_port": s.mtproto_direct_port,
            "mtproto_middle_pool_size": s.mtproto_middle_pool_size,
            "sponsor_active": valid_adtag(&s.adtag),
            "mtproto_secret_configured": valid_mtproto_secret(&s.mtproto_secret),
            "httpmask_mode": s.sudoku_httpmask_mode,
            "sudoku_verified": s.sudoku_verified,
            "sudoku_packed_downlink": s.sudoku_packed_downlink,
            "sudoku_master_public": s.sudoku_master_public,
            "sudoku_configured": s.sudoku_configured,
            "hysteria2_verified": s.hysteria2_verified,
            "cert_path": s.cert_path,
            "key_path": s.key_path,
            "experimental": matches!(p, "sudoku" | "hysteria2"),
        },
    });
    out["health_state"] = serde_json::json!(
        if s.enabled { "needs_review" } else { "disabled" });
    out
}

pub async fn ensure_defaults(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut defaults: Vec<(String, String)> = vec![
        ("host".into(), "example.com".into()),
        ("telegram_token".into(), "".into()),
        ("telegram_chat_id".into(), "".into()),
        ("language".into(), "fa".into()),
        ("tls_cert_path".into(), "".into()),
        ("timezone".into(), "Asia/Tehran".into()),
        ("panel_https".into(), "0".into()),
        ("backup_schedule_enabled".into(), "0".into()),
        ("backup_interval_hours".into(), "24".into()),
        ("backup_retention_count".into(), "7".into()),
        ("backup_last_run_at".into(), "0".into()),
        // Last completed hourly maintenance pass (enforcement proof;
        // independent of the backup schedule above).
        ("maintenance_last_run_at".into(), "0".into()),
        ("data_retention_days".into(), "90".into()),
        ("update_url".into(), "".into()),
    ];
    for e in NOTIFY_EVENTS {
        defaults.push((format!("notify_{e}"), "1".into()));
    }
    for p in PROTOCOLS { defaults.push((format!("port_{p}"), default_port(p).to_string())); }
    // Sudoku defaults: disabled + unverified (experimental gate).
    defaults.push(("proto_sudoku_enabled".into(), "0".into()));
    defaults.push(("proto_sudoku_verified".into(), "0".into()));
    defaults.push(("proto_sudoku_httpmask_mode".into(), "legacy".into()));
    // Packed downlink default ON: pure downlink costs ~4x wire bytes
    // and was the main download-speed ceiling (see PROTOCOLS.md).
    defaults.push(("proto_sudoku_packed_downlink".into(), "1".into()));
    // Hysteria2 re-added gated: disabled + unverified by default.
    // INSERT OR IGNORE: a legacy enabled=1 row is NOT overwritten
    // here (deploy checks it); verified defaults off regardless.
    defaults.push(("proto_hysteria2_enabled".into(), "0".into()));
    defaults.push(("proto_hysteria2_verified".into(), "0".into()));
    for (k, v) in defaults {
        sqlx::query("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)")
            .bind(k).bind(v).execute(pool).await?;
    }
    // WireGuard server keypair (private key stays server-side, never
    // via API; encrypted at rest when a server key is configured).
    let exists: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key='wg_server_private'")
        .fetch_optional(pool).await?;
    if exists.is_none() {
        let secret = x25519_dalek::StaticSecret::from(crate::random_bytes(32).try_into().unwrap_or([0u8;32]));
        let stored = crate::secrets::encrypt_secret(&B64.encode(secret.to_bytes()))
            .map_err(|e| sqlx::Error::Configuration(e.into()))?;
        sqlx::query("INSERT OR IGNORE INTO settings(key,value) VALUES('wg_server_private',?)")
            .bind(stored).execute(pool).await?;
    }
    // Shared MTProto secret (telemt non-sponsor group secret).
    let exists: Option<String> = sqlx::query_scalar(
        "SELECT value FROM settings WHERE key='proto_mtproto_secret'")
        .fetch_optional(pool).await?;
    if exists.is_none() {
        let stored = crate::secrets::encrypt_secret(&crate::random_hex(16))
            .map_err(|e| sqlx::Error::Configuration(e.into()))?;
        sqlx::query("INSERT OR IGNORE INTO settings(key,value) VALUES('proto_mtproto_secret',?)")
            .bind(stored).execute(pool).await?;
    }
    // Pre-existing plaintext secret rows (telegram token, WG server
    // key, user credentials, ...) are encrypted in place by
    // secrets::encrypt_existing_secrets on startup (connect_db).
    Ok(())
}

/// Telegram token, decrypted when stored encrypted. Empty on decrypt
/// failure (logged) so notifications become a no-op instead of sending
/// ciphertext to the Bot API.
pub async fn telegram_token(pool: &SqlitePool) -> String {
    let stored = get(pool, "telegram_token").await;
    match crate::secrets::decrypt_secret(&stored) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("telegram token unavailable: {e}");
            String::new()
        }
    }
}

/// WireGuard server private key (base64), decrypted when stored
/// encrypted. Error is clear (wrong/missing key, tamper) — callers
/// generating configs must surface it, not emit an empty key.
pub async fn wg_server_private(pool: &SqlitePool) -> Result<String, String> {
    crate::secrets::decrypt_secret(&get(pool, "wg_server_private").await)
        .map_err(|e| format!("wg_server_private: {e}"))
}

/// WireGuard server public key (base64), derived from the private key.
pub async fn wg_server_public(pool: &SqlitePool) -> Result<String, String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let priv_b64 = wg_server_private(pool).await?;
    let bytes = B64.decode(&priv_b64).unwrap_or_default();
    if bytes.len() != 32 { return Ok(String::new()); }
    let secret = x25519_dalek::StaticSecret::from(
        <[u8; 32]>::try_from(bytes.as_slice()).unwrap());
    Ok(B64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()))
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
    let stored_token = map.get("telegram_token").cloned().unwrap_or_default();
    let token_set = !stored_token.is_empty();
    let plain_token = crate::secrets::decrypt_secret(&stored_token).unwrap_or_default();
    let panel_port = map.get("panel_port").and_then(|s| s.parse::<i64>().ok())
        .filter(|p| (1..=65535).contains(p)).unwrap_or(fallback_panel_port as i64);
    let mut view = serde_json::json!({
        "host": host,
        "server_host": host,
        "panel_port": panel_port,
        "entry_mode": map.get("entry_mode").cloned().unwrap_or_else(|| "legacy".into()),
        "entry_public_ip": map.get("entry_public_ip").cloned().unwrap_or_default(),
        "entry_domain": map.get("entry_domain").cloned().unwrap_or_default(),
        "cdn_domain": map.get("cdn_domain").cloned().unwrap_or_default(),
        "cdn_edge_ips": map.get("cdn_edge_ips").cloned().unwrap_or_default(),
        "reality_dest": map.get("reality_dest").cloned().unwrap_or_else(|| "www.microsoft.com:443".into()),
        "reality_sni": map.get("reality_sni").cloned().unwrap_or_else(|| "www.microsoft.com".into()),
        "xhttp_direct_mode": map.get("xhttp_direct_mode").cloned().unwrap_or_else(|| "stream-one".into()),
        // Effective front actually used by links/nginx/hosts:
        // VIREON_FRONT_DOMAIN env, else entry_domain above.
        "front_domain": crate::inbounds::effective_front_domain_from_map(map),
        "entry_port": map.get("entry_port").and_then(|v| v.parse::<i64>().ok()).filter(|p| (1..=65535).contains(p)).unwrap_or(443),
        "allocated_ports": map.get("allocated_ports").cloned().unwrap_or_default(),
        "language": map.get("language").cloned().unwrap_or_else(|| "fa".into()),
        "ports": ports,
        "telegram_token": mask(&plain_token),
        "telegram_token_set": token_set,
        "telegram_token_configured": token_set,
        "telegram_chat_id": map.get("telegram_chat_id").cloned().unwrap_or_default(),
        "tls_cert_path": map.get("tls_cert_path").cloned().unwrap_or_default(),
        // Only whether an ingest token exists — never the token/hash.
        "telemetry_token_configured": map.get("telemetry_ingest_token_hash")
            .is_some_and(|v| !v.is_empty()),
        "timezone": map.get("timezone").cloned().unwrap_or_else(|| "Asia/Tehran".into()),
        "panel_https": map.get("panel_https").map(|v| v == "1" || v == "true").unwrap_or(false),
        "backup_schedule_enabled": map.get("backup_schedule_enabled")
            .map(|v| v == "1" || v == "true").unwrap_or(false),
        "backup_interval_hours": map.get("backup_interval_hours")
            .and_then(|v| v.parse::<i64>().ok()).filter(|v| (1..=720).contains(v)).unwrap_or(24),
        "backup_retention_count": map.get("backup_retention_count")
            .and_then(|v| v.parse::<i64>().ok()).filter(|v| (1..=100).contains(v)).unwrap_or(7),
        "backup_last_run_at": map.get("backup_last_run_at")
            .and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
        "maintenance_last_run_at": map.get("maintenance_last_run_at")
            .and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
        "backup_encryption_configured": crate::secrets::backup_encryption_configured(),
        "secret_encryption_configured": crate::secrets::secret_encryption_configured(),
        "data_retention_days": map.get("data_retention_days")
            .and_then(|v| v.parse::<i64>().ok()).filter(|v| (0..=3650).contains(v)).unwrap_or(90),
        "update_url": map.get("update_url").cloned().unwrap_or_default(),
        "version": crate::VERSION,
        "notifications": NOTIFY_EVENTS.iter()
            .map(|e| (e.to_string(), serde_json::json!(notify_enabled(map, e))))
            .collect::<serde_json::Map<String, serde_json::Value>>(),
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
    /// Optional TLS certificate path for expiry monitoring ("" clears).
    pub tls_cert_path: Option<String>,
    pub timezone: Option<String>,
    pub panel_https: Option<bool>,
    pub backup_schedule_enabled: Option<bool>,
    pub backup_interval_hours: Option<i64>,
    pub backup_retention_count: Option<i64>,
    pub data_retention_days: Option<i64>,
    /// Optional HTTPS URL returning {"version": "x.y.z"} (or plain text)
    /// for the update check; "" clears. No default — never guessed.
    pub update_url: Option<String>,
    /// Notification toggles by event name (see NOTIFY_EVENTS).
    pub notifications: Option<HashMap<String, bool>>,
    /// Entry architecture: "legacy" (unchanged), "ip" (single IPv4 +
    /// entry port, no domain), "domain" (front domain + TLS).
    /// Switching only changes creation defaults/new inbounds;
    /// existing inbound rows/configs are never rewritten.
    pub entry_mode: Option<String>,
    pub entry_public_ip: Option<String>,
    pub entry_domain: Option<String>,
    pub entry_port: Option<i64>,
    pub allocated_ports: Option<String>,
    pub cdn_domain: Option<String>,
    pub cdn_edge_ips: Option<String>,
    pub reality_dest: Option<String>,
    pub reality_sni: Option<String>,
    pub xhttp_direct_mode: Option<String>,
}

pub async fn update_settings(
    State(state): State<crate::AppState>, Extension(ctx): Extension<AdminCtx>,
    Json(body): Json<UpdateSettings>,
) -> ApiResult<Json<serde_json::Value>> {
    let pool = state.pool().await;
    // Country cache belongs to the old server: a real host/IP change
    // invalidates the non-manual cached country (it named configs
    // with the previous server's flag until someone re-detected).
    // Unchanged values (the settings page always sends them) and a
    // manual override are left alone.
    let before = get_all(&pool).await;
    let mut geo_target_changed = false;
    if let Some(host) = body.server_host.as_ref().or(body.host.as_ref()) {
        let h = host.trim();
        if !valid_host(h) { return Err(ApiError::bad("invalid host")); }
        if before.get("host").map(|v| v.as_str()) != Some(h) {
            geo_target_changed = true;
        }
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
    // AWG/WG/Hysteria2 UDP port collisions via the generic ports
    // map: same rejection as PUT /api/protocols/{protocol}. Only
    // UDP listeners collide; equal TCP ports are fine.
    {
        let map = get_all(&pool).await;
        let wg = protocol_settings(&map, "wireguard");
        let hy2 = protocol_settings(&map, "hysteria2");
        let new_port = |name: &str, cur: i64| port_updates.iter()
            .find(|(p, _)| *p == name).map(|(_, v)| *v).unwrap_or(cur);
        let eff_wg = new_port("wireguard", wg.port);
        let eff_hy2 = new_port("hysteria2", hy2.port);
        if wg.awg_enabled && wg.awg_port == eff_wg {
            return Err(ApiError::bad(format!(
                "wireguard port {eff_wg} collides with awg_port; \
                 set a distinct awg_port")));
        }
        if hy2.enabled {
            if let Some(msg) = crate::protocols::hysteria2_udp_collision(
                eff_hy2, wg.enabled, eff_wg, wg.awg_enabled, wg.awg_port) {
                return Err(ApiError::bad(msg));
            }
        }
    }
    for (proto, port) in port_updates {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
        set(&pool, &format!("port_{proto}"), &port.to_string()).await?;
        // Same resurrection guard as PUT /api/protocols/{p}: a
        // disabled legacy duplicate next to enabled domain
        // inbounds is not rewritten by a settings port change.
        crate::inbounds::sync_legacy_inbound(
            &pool, proto, None, Some(port), None, None, None, None, None)
            .await;
    }
    if let Some(t) = body.telegram_bot_token.as_ref().or(body.telegram_token.as_ref()) {
        // Ignore masked echo-backs from the UI
        if !t.starts_with('•') {
            let stored = crate::secrets::encrypt_secret(t.trim())
                .map_err(ApiError::internal)?;
            set(&pool, "telegram_token", &stored).await?;
        }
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
    if let Some(path) = &body.tls_cert_path {
        let path = path.trim();
        if path.len() > 512 || path.contains(['\n', '\r', '\0']) {
            return Err(ApiError::bad("invalid tls_cert_path"));
        }
        set(&pool, "tls_cert_path", path).await?;
    }
    if let Some(tz) = &body.timezone {
        let tz = tz.trim();
        if tz.is_empty() || tz.len() > 64
            || !tz.chars().all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c)) {
            return Err(ApiError::bad("invalid timezone"));
        }
        set(&pool, "timezone", tz).await?;
    }
    if let Some(v) = body.panel_https {
        set(&pool, "panel_https", if v { "1" } else { "0" }).await?;
    }
    if let Some(v) = body.backup_schedule_enabled {
        set(&pool, "backup_schedule_enabled", if v { "1" } else { "0" }).await?;
    }
    if let Some(v) = body.backup_interval_hours {
        if !(1..=720).contains(&v) {
            return Err(ApiError::bad("backup_interval_hours out of range (1..=720)"));
        }
        set(&pool, "backup_interval_hours", &v.to_string()).await?;
    }
    if let Some(v) = body.backup_retention_count {
        if !(1..=100).contains(&v) {
            return Err(ApiError::bad("backup_retention_count out of range (1..=100)"));
        }
        set(&pool, "backup_retention_count", &v.to_string()).await?;
    }
    if let Some(v) = body.data_retention_days {
        if !(0..=3650).contains(&v) {
            return Err(ApiError::bad("data_retention_days out of range (0=keep forever)"));
        }
        set(&pool, "data_retention_days", &v.to_string()).await?;
    }
    if let Some(url) = &body.update_url {
        let url = url.trim();
        if !url.is_empty() && (!url.starts_with("https://") || url.len() > 512
            || url.contains(char::is_whitespace)) {
            return Err(ApiError::bad("update_url must be an https:// URL or empty"));
        }
        set(&pool, "update_url", url).await?;
    }
    if let Some(m) = &body.entry_mode {
        let m = m.trim().to_ascii_lowercase();
        if !matches!(m.as_str(), "legacy" | "ip" | "domain") {
            return Err(ApiError::bad("entry_mode must be legacy, ip or domain"));
        }
        set(&pool, "entry_mode", &m).await?;
    }
    if let Some(ip) = &body.entry_public_ip {
        let ip = ip.trim();
        if !ip.is_empty() && ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(ApiError::bad("entry_public_ip must be a public IPv4 or empty"));
        }
        if before.get("entry_public_ip").map(|v| v.as_str()).unwrap_or("") != ip {
            geo_target_changed = true;
        }
        set(&pool, "entry_public_ip", ip).await?;
        if !ip.is_empty() { set(&pool, "host", ip).await?; }
    }
    if let Some(d) = &body.entry_domain {
        let d = d.trim().trim_start_matches("https://").trim_end_matches('/');
        if !d.is_empty() && (!valid_host(d) || d.parse::<std::net::IpAddr>().is_ok()) {
            return Err(ApiError::bad("entry_domain must be a domain name or empty"));
        }
        let changed = before.get("entry_domain")
            .map(|v| v.as_str()).unwrap_or("") != d;
        set(&pool, "entry_domain", d).await?;
        if changed {
            // entry_domain is the front-domain fallback (env
            // empty): existing domain inbounds + nginx routes
            // move to it now, not on some later restart.
            crate::inbounds::apply_entry_domain_change(&pool).await;
        }
    }
    if let Some(port) = body.entry_port {
        if !(1..=65535).contains(&port) {
            return Err(ApiError::bad("entry_port out of range"));
        }
        let panel_port = get_all(&pool).await.get("panel_port")
            .and_then(|v| v.parse::<i64>().ok()).unwrap_or(8080);
        if port == 22 || port == panel_port {
            return Err(ApiError::bad(format!(
                "entry port {port} collides with SSH/panel port; choose another")));
        }
        set(&pool, "entry_port", &port.to_string()).await?;
    }
    if let Some(ap) = &body.allocated_ports {
        if ap.len() > 512 { return Err(ApiError::bad("allocated_ports too long")); }
        set(&pool, "allocated_ports", ap.trim()).await?;
    }
    if let Some(d) = &body.cdn_domain {
        let d = crate::inbounds::normalize_front_domain(d);
        if !body.cdn_domain.as_deref().unwrap_or("").trim().is_empty() && d.is_empty() {
            return Err(ApiError::bad("cdn_domain must be a domain name or empty"));
        }
        set(&pool, "cdn_domain", &d).await?;
    }
    if let Some(ips) = &body.cdn_edge_ips {
        let list: Vec<&str> = ips.split([',',' ','\n']).map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
        if list.len() > 8 || list.iter().any(|ip| ip.parse::<std::net::Ipv4Addr>().is_err()) {
            return Err(ApiError::bad("cdn_edge_ips must be up to 8 IPv4 addresses"));
        }
        set(&pool, "cdn_edge_ips", &list.join(",")).await?;
    }
    if let Some(v)=&body.reality_dest { let v=v.trim(); if !v.is_empty() && (!v.contains(':') || v.contains(char::is_whitespace)) { return Err(ApiError::bad("reality_dest must be host:port")); } set(&pool,"reality_dest",v).await?; }
    if let Some(v)=&body.reality_sni { let v=v.trim(); if !v.is_empty() && !valid_host(v) { return Err(ApiError::bad("invalid reality_sni")); } set(&pool,"reality_sni",v).await?; }
    if let Some(v)=&body.xhttp_direct_mode { let v=v.trim(); if !matches!(v,"auto"|"packet-up"|"stream-up"|"stream-one") { return Err(ApiError::bad("invalid xhttp_direct_mode")); } set(&pool,"xhttp_direct_mode",v).await?; }
    if let Some(notifications) = &body.notifications {
        for (event, enabled) in notifications {
            if !NOTIFY_EVENTS.contains(&event.as_str()) {
                return Err(ApiError::bad(format!("unknown notification event {event}")));
            }
            set(&pool, &format!("notify_{event}"), if *enabled { "1" } else { "0" }).await?;
        }
    }
    if geo_target_changed {
        // Manual override (incl. one set in this same request) wins.
        let _ = crate::geo::invalidate_cache(&pool).await;
    }
    audit::log(&pool, Some(ctx.admin_id), "settings.update", "settings", "").await;
    Ok(Json(public_view(&get_all(&pool).await, state.panel_port)))
}

/// Compare dotted numeric versions ("1.2.3" vs "1.10.0"); leading "v"
/// and suffixes ("-beta") are ignored. None when unparseable.
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let parse = |v: &str| -> Option<Vec<i64>> {
        let v = v.trim().trim_start_matches('v');
        let core = v.split(['-', '+']).next().unwrap_or("");
        if core.is_empty() { return None; }
        core.split('.').map(|part| part.parse::<i64>().ok()).collect()
    };
    let (a, b) = (parse(a)?, parse(b)?);
    for i in 0..a.len().max(b.len()) {
        let ord = a.get(i).copied().unwrap_or(0).cmp(&b.get(i).copied().unwrap_or(0));
        if ord != std::cmp::Ordering::Equal { return Some(ord); }
    }
    Some(std::cmp::Ordering::Equal)
}

/// GET /api/version — local version always; latest only when the
/// operator configured `update_url` (https, returns {"version":...}
/// or plain text). Without a URL nothing is guessed: latest=null.
pub async fn version_check(State(state): State<crate::AppState>)
    -> ApiResult<Json<serde_json::Value>>
{
    let pool = state.pool().await;
    let url = get(&pool, "update_url").await;
    if url.is_empty() {
        return Ok(Json(serde_json::json!({
            "version": crate::VERSION, "update_configured": false,
            "latest_version": null, "update_available": null,
            "note": "set update_url in settings to enable update checks",
        })));
    }
    let fetched = async {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5)).build()
            .map_err(|e| e.to_string())?;
        let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("update URL returned HTTP {}", resp.status()));
        }
        resp.text().await.map_err(|e| e.to_string())
    }.await;
    match fetched {
        Ok(text) => {
            let latest = serde_json::from_str::<serde_json::Value>(&text).ok()
                .and_then(|v| v["version"].as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| text.trim().to_string());
            let available = compare_versions(&latest, crate::VERSION)
                .map(|o| o == std::cmp::Ordering::Greater);
            Ok(Json(serde_json::json!({
                "version": crate::VERSION, "update_configured": true,
                "latest_version": latest, "update_available": available,
            })))
        }
        Err(e) => Ok(Json(serde_json::json!({
            "version": crate::VERSION, "update_configured": true,
            "latest_version": null, "update_available": null, "error": e,
        }))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_ca256_normalization() {
        let pin = "ab".repeat(32);
        assert_eq!(normalize_pinned_ca256(&pin).as_deref(), Some(pin.as_str()));
        // openssl fingerprint form: uppercase, colon-separated.
        let colon = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        assert_eq!(normalize_pinned_ca256(&colon).as_deref(), Some(pin.as_str()));
        assert_eq!(normalize_pinned_ca256(""), None);
        assert_eq!(normalize_pinned_ca256(&"a".repeat(63)), None);
        assert_eq!(normalize_pinned_ca256(&"g".repeat(64)), None);
        // Stored invalid value reads back as unset, valid as lowercase.
        let mut map = HashMap::new();
        map.insert("proto_hysteria2_pinned_ca256".to_string(), "junk".to_string());
        assert_eq!(protocol_settings(&map, "hysteria2").pinned_ca256, "");
        map.insert("proto_hysteria2_pinned_ca256".to_string(), "AB".repeat(32));
        assert_eq!(protocol_settings(&map, "hysteria2").pinned_ca256, pin);
    }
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
    #[test]
    fn public_view_stage6_fields_and_notifications() {
        let mut map = HashMap::new();
        map.insert("notify_disk".to_string(), "0".to_string());
        map.insert("backup_schedule_enabled".to_string(), "1".to_string());
        map.insert("backup_interval_hours".to_string(), "12".to_string());
        let v = public_view(&map, 8080);
        assert_eq!(v["timezone"], "Asia/Tehran");
        assert_eq!(v["backup_schedule_enabled"], true);
        assert_eq!(v["backup_interval_hours"], 12);
        assert_eq!(v["backup_retention_count"], 7);
        assert_eq!(v["data_retention_days"], 90);
        assert_eq!(v["notifications"]["disk"], false);
        assert_eq!(v["notifications"]["expiry"], true);
        assert_eq!(v["version"], crate::VERSION);
    }
    #[test]
    fn version_comparison() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("0.2.0", "0.1.0"), Some(Greater));
        assert_eq!(compare_versions("v1.0.0", "1.0.0"), Some(Equal));
        assert_eq!(compare_versions("1.10.0", "1.9.9"), Some(Greater));
        assert_eq!(compare_versions("0.1", "0.1.0"), Some(Equal));
        assert_eq!(compare_versions("junk", "1.0.0"), None);
    }

}