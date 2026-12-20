//! Protocol adapters: client link + server config generation, structural
//! validation, and a safe (fixed-argv, allowlisted, never-shell) command layer.
//! NOTE: generation/validation only — no proxy/VPN process is started here
//! except via the explicit admin service endpoint on a real deployment.
use crate::{audit, auth::AdminCtx, settings, ApiError, ApiResult};
use axum::{extract::{Path, State}, Extension, Json};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

pub const PROTOCOLS: [&str; 7] = [
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "wireguard", "mtproto",
];
pub const SS_METHOD: &str = "chacha20-ietf-poly1305";

pub fn is_protocol(p: &str) -> bool { PROTOCOLS.contains(&p) }

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Generate per-user credentials for every protocol.
/// Returns (protocol, credential, extra_json).
pub fn generate_credentials(user_id: i64) -> Vec<(String, String, Value)> {
    let wg_secret = x25519_dalek::StaticSecret::from(
        crate::random_bytes(32).try_into().unwrap_or([0u8; 32]));
    let wg_public = x25519_dalek::PublicKey::from(&wg_secret);
    // Peer addresses live in 10.66.0.0/16; the server endpoint is
    // 10.66.0.1/16 (see server_config). First 250 users are 10.66.0.x.
    // A mismatched endpoint subnet (e.g. /24 on a different third octet)
    // breaks WireGuard return routing — keep these consistent.
    let addr = format!("10.66.{}.{}/32", (user_id / 250).min(250), (user_id % 250) + 2);
    vec![
        ("vless".into(), uuid::Uuid::new_v4().to_string(), json!({})),
        ("vmess".into(), uuid::Uuid::new_v4().to_string(), json!({})),
        ("trojan".into(), crate::random_hex(16), json!({})),
        ("shadowsocks".into(), crate::random_hex(16), json!({"method": SS_METHOD})),
        ("hysteria2".into(), crate::random_hex(16), json!({})),
        ("wireguard".into(), B64.encode(wg_secret.to_bytes()),
            json!({"public_key": B64.encode(wg_public.as_bytes()), "address": addr})),
        ("mtproto".into(), crate::random_hex(16), json!({})),
    ]
}

pub struct LinkCtx<'a> {
    pub host: &'a str,
    pub port: i64,
    pub name: &'a str,
    /// WireGuard server public key (base64), only needed for wireguard.
    pub wg_server_public: &'a str,
    /// Stored per-protocol settings (PUT /api/protocols/{protocol});
    /// empty strings fall back to the protocol defaults in client_link.
    pub transport: &'a str,
    pub security: &'a str,
    pub path: &'a str,
    /// TLS SNI override (Hysteria2); empty = derive from host.
    pub sni: &'a str,
    /// Hysteria2: insecure=1 for self-signed core certs.
    pub insecure: bool,
}

/// Build a client config link for one protocol.
pub fn client_link(protocol: &str, credential: &str, extra: &Value, ctx: &LinkCtx) -> Result<String, String> {
    if ctx.host.is_empty() { return Err("host not configured".into()); }
    if !(1..=65535).contains(&ctx.port) { return Err("invalid port".into()); }
    let (h, p, name) = (ctx.host, ctx.port, urlencode(ctx.name));
    let transport = if ctx.transport.is_empty() { settings::default_transport(protocol) } else { ctx.transport };
    let security = if ctx.security.is_empty() { settings::default_security(protocol) } else { ctx.security };
    let path_q = if ctx.path.is_empty() { String::new() }
        else { format!("&path={}", urlencode(ctx.path)) };
    Ok(match protocol {
        "vless" => format!("vless://{credential}@{h}:{p}?encryption=none&security={security}&type={transport}&sni={h}{path_q}#{name}"),
        "vmess" => {
            let cfg = json!({"v":"2","ps":ctx.name,"add":h,"port":p.to_string(),"id":credential,
                "aid":"0","scy":"auto","net":transport,"type":"none","host":h,"path":ctx.path,
                "tls": if security == "tls" { "tls" } else { "" },"sni":h});
            format!("vmess://{}", B64.encode(cfg.to_string()))
        }
        "trojan" => format!("trojan://{}@{h}:{p}?security={security}&type={transport}&sni={h}{path_q}#{name}", urlencode(credential)),
        "shadowsocks" => {
            let method = extra.get("method").and_then(|v| v.as_str()).unwrap_or(SS_METHOD);
            let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{credential}"));
            format!("ss://{userinfo}@{h}:{p}#{name}")
        }
        "hysteria2" => {
            // Root cause of the Altare failure: insecure=0 + sni=<IP> made
            // clients reject the core's self-signed cert (CN=panel domain)
            // before any packet reached the server. SNI comes from the
            // proto_hysteria2_sni setting when set; otherwise the host is
            // used only when it is a hostname (an IP is never a valid SNI
            // for the self-signed cert). insecure defaults to 1 in
            // self-signed mode (see settings::protocol_settings).
            let sni = if !ctx.sni.is_empty() { ctx.sni }
                else if h.parse::<std::net::IpAddr>().is_err() { h } else { "" };
            let sni_q = if sni.is_empty() { String::new() }
                else { format!("sni={}&", urlencode(sni)) };
            // sing-box inbound sets tls.alpn=["h3"] and no obfs
            // (no salamander), so the link must advertise alpn=h3 and
            // must NOT carry an obfs/obfs-password param — an obfs
            // mismatch makes the server silently drop the handshake.
            format!("hysteria2://{}@{h}:{p}/?{sni_q}insecure={}&alpn=h3#{name}",
                urlencode(credential), if ctx.insecure { 1 } else { 0 })
        }
        "wireguard" => {
            let address = extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32");
            // allowedips is mandatory for several clients (v2rayNG /
            // Hiddify / Amnezia-style parsers): without it they import
            // the peer with no routes (or as AmneziaWG obfs) and the
            // handshake never completes even though packets arrive.
            format!("wireguard://{}@{h}:{p}?publickey={}&address={}&allowedips={}&mtu=1280#{name}",
                urlencode(credential), urlencode(ctx.wg_server_public), urlencode(address),
                urlencode("0.0.0.0/0,::/0"))
        }
        "mtproto" => format!("tg://proxy?server={h}&port={p}&secret={credential}"),
        _ => return Err(format!("unknown protocol {protocol}")),
    })
}

/// WireGuard client config file text (in addition to the link form).
pub fn wireguard_client_config(credential: &str, extra: &Value, ctx: &LinkCtx) -> String {
    let address = extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32");
    format!("[Interface]\nPrivateKey = {credential}\nAddress = {address}\nDNS = 1.1.1.1\nMTU = 1280\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
        ctx.wg_server_public, ctx.host, ctx.port)
}

pub struct ServerUser {
    pub username: String,
    pub credential: String,
    pub extra: Value,
}

/// Server-side config JSON. sing-box inbound shapes for vless/vmess/trojan/
/// shadowsocks/hysteria2/wireguard; a generic shape for mtproto (not sing-box).
pub fn server_config(protocol: &str, port: i64, users: &[ServerUser], wg_server_private: &str)
    -> Result<Value, String>
{
    if !(1..=65535).contains(&port) { return Err("invalid port".into()); }
    let base = |ty: &str| json!({"type": ty, "tag": format!("{ty}-in"),
        "listen": "::", "listen_port": port});
    Ok(match protocol {
        "vless" => { let mut c = base("vless");
            c["users"] = json!(users.iter().map(|u| json!({"name": u.username, "uuid": u.credential, "flow": ""})).collect::<Vec<_>>());
            c["tls"] = json!({"enabled": true, "server_name": "", "certificate_path": "/etc/vireon/cert.pem", "key_path": "/etc/vireon/key.pem"});
            c }
        "vmess" => { let mut c = base("vmess");
            c["users"] = json!(users.iter().map(|u| json!({"name": u.username, "uuid": u.credential, "alterId": 0})).collect::<Vec<_>>());
            c["tls"] = json!({"enabled": true, "certificate_path": "/etc/vireon/cert.pem", "key_path": "/etc/vireon/key.pem"});
            c }
        "trojan" => { let mut c = base("trojan");
            c["users"] = json!(users.iter().map(|u| json!({"name": u.username, "password": u.credential})).collect::<Vec<_>>());
            c["tls"] = json!({"enabled": true, "certificate_path": "/etc/vireon/cert.pem", "key_path": "/etc/vireon/key.pem"});
            c }
        "shadowsocks" => { let mut c = base("shadowsocks");
            c["method"] = json!(SS_METHOD);
            c["users"] = json!(users.iter().map(|u| json!({"name": u.username, "password": u.credential})).collect::<Vec<_>>());
            c }
        "hysteria2" => { let mut c = base("hysteria2");
            c["users"] = json!(users.iter().map(|u| json!({"name": u.username, "password": u.credential})).collect::<Vec<_>>());
            c["tls"] = json!({"enabled": true, "alpn": ["h3"], "certificate_path": "/etc/vireon/cert.pem", "key_path": "/etc/vireon/key.pem"});
            c }
        "wireguard" => json!({"type": "wireguard", "tag": "wireguard-in", "listen_port": port,
            "address": ["10.66.0.1/16"], "private_key": wg_server_private, "mtu": 1280,
            "peers": users.iter().map(|u| json!({
                "public_key": u.extra.get("public_key").and_then(|v| v.as_str()).unwrap_or(""),
                "allowed_ips": [u.extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32")],
            })).collect::<Vec<_>>() }),
        "mtproto" => json!({"type": "mtproto", "tag": "mtproto-in", "listen": "::", "listen_port": port,
            "users": users.iter().map(|u| json!({"name": u.username, "secret": u.credential})).collect::<Vec<_>>() }),
        _ => return Err(format!("unknown protocol {protocol}")),
    })
}

/// Structural validation of a client link (not a live connectivity test).
pub fn validate_link(protocol: &str, link: &str) -> Result<(), String> {
    let prefix = match protocol {
        "vless" => "vless://", "vmess" => "vmess://", "trojan" => "trojan://",
        "shadowsocks" => "ss://", "hysteria2" => "hysteria2://",
        "wireguard" => "wireguard://", "mtproto" => "tg://proxy?",
        _ => return Err(format!("unknown protocol {protocol}")),
    };
    let rest = link.strip_prefix(prefix).ok_or("wrong scheme")?;
    match protocol {
        "vmess" => {
            let decoded = B64.decode(rest.trim()).map_err(|_| "vmess payload not base64")?;
            let v: Value = serde_json::from_slice(&decoded).map_err(|_| "vmess payload not json")?;
            for k in ["add", "port", "id"] {
                if v.get(k).is_none() { return Err(format!("vmess missing {k}")); }
            }
            uuid::Uuid::parse_str(v["id"].as_str().unwrap_or("")).map_err(|_| "vmess id not uuid")?;
        }
        "mtproto" => {
            if !rest.contains("server=") || !rest.contains("port=") || !rest.contains("secret=") {
                return Err("mtproto link missing params".into());
            }
        }
        "wireguard" => {
            for k in ["publickey=", "address=", "allowedips="] {
                if !rest.contains(k) { return Err(format!("wireguard link missing {k}")); }
            }
            if !rest.contains('@') { return Err("missing host".into()); }
        }
        "hysteria2" => {
            if rest.contains("obfs") { return Err("hysteria2 obfs not configured on server".into()); }
            if !rest.contains('@') { return Err("missing host".into()); }
        }
        "vless" => {
            let cred = rest.split('@').next().unwrap_or("");
            uuid::Uuid::parse_str(cred).map_err(|_| "vless credential not uuid")?;
            if !rest.contains('@') { return Err("missing host".into()); }
        }
        _ => {
            if !rest.contains('@') { return Err("missing host".into()); }
            let hostport = rest.split('@').nth(1).unwrap_or("");
            let port_str = hostport.split(['?', '/', '#']).next().unwrap_or("")
                .rsplit(':').next().unwrap_or("");
            let port: i64 = port_str.parse().map_err(|_| "missing/invalid port")?;
            if !(1..=65535).contains(&port) { return Err("port out of range".into()); }
        }
    }
    Ok(())
}

/// Structural validation of a generated server config.
pub fn validate_server_config(protocol: &str, cfg: &Value) -> Result<(), String> {
    if !is_protocol(protocol) { return Err("unknown protocol".into()); }
    let ty = cfg.get("type").and_then(|v| v.as_str()).ok_or("missing type")?;
    let expected = if protocol == "shadowsocks" { "shadowsocks" } else { protocol };
    if ty != expected { return Err(format!("type mismatch: {ty} != {expected}")); }
    let port = cfg.get("listen_port").and_then(|v| v.as_i64()).ok_or("missing listen_port")?;
    if !(1..=65535).contains(&port) { return Err("port out of range".into()); }
    if protocol == "wireguard" {
        if cfg.get("private_key").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            return Err("missing private_key".into());
        }
        if !cfg.get("peers").map(|v| v.is_array()).unwrap_or(false) { return Err("missing peers".into()); }
    } else if !cfg.get("users").map(|v| v.is_array()).unwrap_or(false) {
        return Err("missing users array".into());
    }
    Ok(())
}

// ---------- safe command layer: fixed argv from an allowlist, never shell ----------
pub const SERVICE_ALLOWLIST: [&str; 4] = [
    "vireon-singbox", "vireon-hysteria2", "vireon-wireguard", "vireon-mtproto",
];
pub fn service_for(protocol: &str) -> Option<&'static str> {
    match protocol {
        "vless" | "vmess" | "trojan" | "shadowsocks" => Some("vireon-singbox"),
        "hysteria2" => Some("vireon-hysteria2"),
        "wireguard" => Some("vireon-wireguard"),
        "mtproto" => Some("vireon-mtproto"),
        _ => None,
    }
}
/// Build argv for a service action. Rejects anything outside the allowlist.
pub fn service_argv(service: &str, action: &str) -> Result<Vec<String>, String> {
    if !SERVICE_ALLOWLIST.contains(&service) { return Err(format!("service not allowlisted: {service}")); }
    if !["start", "stop", "restart", "status", "is-active"].contains(&action) {
        return Err(format!("action not allowlisted: {action}"));
    }
    Ok(vec!["systemctl".into(), action.into(), service.into()])
}
/// argv for `sing-box check -c <path>`; path must live under the config dir.
pub fn singbox_check_argv(config_path: &str) -> Result<Vec<String>, String> {
    if config_path.contains("..") || !config_path.starts_with("/etc/vireon/") {
        return Err("config path outside /etc/vireon".into());
    }
    Ok(vec!["sing-box".into(), "check".into(), "-c".into(), config_path.into()])
}
/// Execute an allowlisted argv directly (exec, no shell). Only called from the
/// explicit admin service endpoint on a real deployment — never in tests.
pub async fn run_argv(argv: &[String]) -> Result<(bool, String), String> {
    if argv.is_empty() { return Err("empty argv".into()); }
    if !["systemctl", "sing-box"].contains(&argv[0].as_str()) {
        return Err("program not allowlisted".into());
    }
    let out = tokio::process::Command::new(&argv[0]).args(&argv[1..])
        .output().await.map_err(|e| e.to_string())?;
    Ok((out.status.success(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))))
}

// ---------- HTTP handlers ----------
pub async fn list_protocols(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let items: Vec<Value> = PROTOCOLS.iter().map(|p| settings::protocol_json(&map, p)).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Deserialize, Default)]
pub struct ProtocolSettingsBody {
    pub port: Option<i64>,
    pub transport: Option<String>,
    pub security: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub sni: Option<String>,
    pub insecure: Option<bool>,
    pub enabled: Option<bool>,
}

/// PUT /api/protocols/{protocol} — persist enabled + settings in the
/// settings table. Accepts the frontend shape
/// `{enabled, settings:{port,transport,security,path,host}, ...settings}`
/// (flattened copy included); nested `settings` wins over flattened fields.
#[derive(Deserialize, Default)]
pub struct UpdateProtocolBody {
    pub enabled: Option<bool>,
    pub settings: Option<ProtocolSettingsBody>,
    #[serde(flatten)]
    pub flat: ProtocolSettingsBody,
}

pub async fn update_protocol(
    State(state): State<crate::AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(protocol): Path<String>, Json(body): Json<UpdateProtocolBody>,
) -> ApiResult<Json<Value>> {
    if !is_protocol(&protocol) { return Err(ApiError::not_found("unknown protocol")); }
    let nested = body.settings.unwrap_or_default();
    let pick = |n: Option<String>, f: Option<String>| n.or(f);
    let enabled = body.enabled.or(nested.enabled).or(body.flat.enabled);
    let port = nested.port.or(body.flat.port);
    let transport = pick(nested.transport, body.flat.transport);
    let security = pick(nested.security, body.flat.security);
    let path = pick(nested.path, body.flat.path);
    let host = pick(nested.host, body.flat.host);
    let sni = pick(nested.sni, body.flat.sni);
    let insecure = nested.insecure.or(body.flat.insecure);

    let pool = state.pool().await;
    if let Some(en) = enabled {
        settings::set(&pool, &format!("proto_{protocol}_enabled"), if en { "1" } else { "0" }).await?;
    }
    if let Some(port) = port {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
        settings::set(&pool, &format!("port_{protocol}"), &port.to_string()).await?;
    }
    for (key, value) in [("transport", transport), ("security", security)] {
        if let Some(v) = value {
            let v = v.trim();
            if v.len() > 32 || !v.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
                return Err(ApiError::bad(format!("invalid {key}")));
            }
            settings::set(&pool, &format!("proto_{protocol}_{key}"), v).await?;
        }
    }
    if let Some(v) = path {
        let v = v.trim();
        if v.len() > 256 || v.contains(char::is_whitespace) {
            return Err(ApiError::bad("invalid path"));
        }
        settings::set(&pool, &format!("proto_{protocol}_path"), v).await?;
    }
    if let Some(v) = host {
        let v = v.trim();
        if !v.is_empty() && !settings::valid_host(v) {
            return Err(ApiError::bad("invalid host"));
        }
        settings::set(&pool, &format!("proto_{protocol}_host"), v).await?;
    }
    if let Some(v) = sni {
        let v = v.trim();
        if !v.is_empty() && !settings::valid_host(v) {
            return Err(ApiError::bad("invalid sni"));
        }
        settings::set(&pool, &format!("proto_{protocol}_sni"), v).await?;
    }
    if let Some(v) = insecure {
        settings::set(&pool, &format!("proto_{protocol}_insecure"),
            if v { "1" } else { "0" }).await?;
    }
    audit::log(&pool, Some(ctx.admin_id), "protocol.update", &protocol, "").await;
    let map = settings::get_all(&pool).await;
    Ok(Json(settings::protocol_json(&map, &protocol)))
}

pub async fn get_server_config(
    State(state): State<crate::AppState>, Path(protocol): Path<String>,
) -> ApiResult<Json<Value>> {
    if !is_protocol(&protocol) { return Err(ApiError::not_found("unknown protocol")); }
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let port = map.get(&format!("port_{protocol}")).and_then(|s| s.parse().ok())
        .unwrap_or(settings::default_port(&protocol));
    let rows = sqlx::query(
        "SELECT u.username AS username, up.credential AS credential, up.extra_json AS extra_json \
         FROM user_protocols up JOIN users u ON u.id=up.user_id \
         WHERE up.protocol=? AND up.enabled=1 AND u.enabled=1 ORDER BY u.id")
        .bind(&protocol).fetch_all(&pool).await?;
    use sqlx::Row;
    let users: Vec<ServerUser> = rows.iter().map(|r| ServerUser {
        username: r.get("username"), credential: r.get("credential"),
        extra: serde_json::from_str(&r.get::<String, _>("extra_json")).unwrap_or(json!({})),
    }).collect();
    let wg_priv = if protocol == "wireguard" { settings::get(&pool, "wg_server_private").await } else { String::new() };
    let cfg = server_config(&protocol, port, &users, &wg_priv).map_err(ApiError::bad)?;
    validate_server_config(&protocol, &cfg).map_err(ApiError::internal)?;
    // Never hand the WG server private key back over the API.
    let mut public = cfg.clone();
    if protocol == "wireguard" { public["private_key"] = json!("***"); }
    Ok(Json(json!({"protocol": protocol, "config": public})))
}

#[derive(Deserialize)]
pub struct ValidateBody { pub protocol: String, pub link: Option<String>, pub config: Option<Value> }

pub async fn validate(Json(body): Json<ValidateBody>) -> ApiResult<Json<Value>> {
    let mut results = json!({});
    if let Some(link) = &body.link {
        results["link"] = match validate_link(&body.protocol, link) {
            Ok(()) => json!({"valid": true}),
            Err(e) => json!({"valid": false, "error": e}),
        };
    }
    if let Some(cfg) = &body.config {
        results["config"] = match validate_server_config(&body.protocol, cfg) {
            Ok(()) => json!({"valid": true}),
            Err(e) => json!({"valid": false, "error": e}),
        };
    }
    if body.link.is_none() && body.config.is_none() {
        return Err(ApiError::bad("provide link and/or config"));
    }
    Ok(Json(results))
}

#[derive(Deserialize)]
pub struct ServiceBody { pub action: String, pub dry_run: Option<bool> }

pub async fn service_action(
    State(state): State<crate::AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(protocol): Path<String>, Json(body): Json<ServiceBody>,
) -> ApiResult<Json<Value>> {
    let service = service_for(&protocol).ok_or_else(|| ApiError::not_found("unknown protocol"))?;
    let argv = service_argv(service, &body.action).map_err(ApiError::bad)?;
    if body.dry_run.unwrap_or(false) {
        return Ok(Json(json!({"dry_run": true, "argv": argv})));
    }
    let pool = state.pool().await;
    audit::log(&pool, Some(ctx.admin_id), "protocol.service", &protocol, &body.action).await;
    let (ok, output) = run_argv(&argv).await.map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": ok, "argv": argv, "output": output})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_seven_links_generate_and_validate() {
        let creds = generate_credentials(7);
        assert_eq!(creds.len(), 7);
        for (proto, cred, extra) in &creds {
            let ctx = LinkCtx { host: "example.com", port: settings::default_port(proto),
                name: "alice", wg_server_public: "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                transport: "", security: "", path: "", sni: "", insecure: true };
            let link = client_link(proto, cred, extra, &ctx).unwrap();
            validate_link(proto, &link).unwrap_or_else(|e| panic!("{proto} link invalid: {e} ({link})"));
            let cfg = server_config(proto, ctx.port,
                &[ServerUser { username: "alice".into(), credential: cred.clone(), extra: extra.clone() }],
                "c2VydmVycHJpdmF0ZQ==").unwrap();
            validate_server_config(proto, &cfg).unwrap();
        }
    }
    #[test]
    fn link_prefixes() {
        let creds = generate_credentials(1);
        let expect = ["vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "wireguard://", "tg://proxy?"];
        for ((proto, cred, extra), pre) in creds.iter().zip(expect) {
            let ctx = LinkCtx { host: "h.example.com", port: 443, name: "bob", wg_server_public: "AAAA",
                transport: "", security: "", path: "", sni: "", insecure: true };
            assert!(client_link(proto, cred, extra, &ctx).unwrap().starts_with(pre), "{proto}");
        }
    }
    #[test]
    fn command_allowlist() {
        assert_eq!(service_argv("vireon-singbox", "restart").unwrap(),
            vec!["systemctl", "restart", "vireon-singbox"]);
        assert!(service_argv("sshd", "restart").is_err());
        assert!(service_argv("vireon-singbox", "restart; rm -rf /").is_err());
        assert!(singbox_check_argv("/etc/vireon/config.json").is_ok());
        assert!(singbox_check_argv("/etc/passwd").is_err());
        assert!(singbox_check_argv("/etc/vireon/../passwd").is_err());
    }
    #[test]
    fn hysteria2_link_insecure_and_sni() {
        // Altare case: host is an IP, core cert is self-signed with
        // CN=panel domain. Link must carry insecure=1 and that SNI,
        // never insecure=0 + sni=<IP> (clients reject before sending).
        let ctx = LinkCtx { host: "195.63.225.54", port: 25167,
            name: "🇨🇿 Czechia | Hysteria2", wg_server_public: "",
            transport: "", security: "", path: "",
            sni: "vireon-panel.go.altare.global", insecure: true };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(link.contains("insecure=1"), "{link}");
        assert!(link.contains("sni=vireon-panel.go.altare.global"), "{link}");
        assert!(!link.contains("sni=195.63.225.54"), "{link}");
        assert!(link.contains("alpn=h3"), "{link}");
        assert!(!link.contains("obfs"), "{link}");
        validate_link("hysteria2", &link).unwrap();
        // IP host without SNI setting: no bogus IP SNI is emitted.
        let ctx = LinkCtx { sni: "", ..ctx };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(!link.contains("sni="), "{link}");
        assert!(link.contains("insecure=1"), "{link}");
        // Real cert mode: hostname host + insecure off.
        let ctx = LinkCtx { host: "vpn.example.com", sni: "", insecure: false, ..ctx };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(link.contains("sni=vpn.example.com"), "{link}");
        assert!(link.contains("insecure=0"), "{link}");
    }
    #[test]
    fn wireguard_subnet_consistent() {
        // Peer address, fallback address and server endpoint must share
        // the 10.66.0.0/16 subnet (10.66.0.x for the first 250 users).
        let creds = generate_credentials(1);
        let (_, _, extra) = creds.iter().find(|(p, _, _)| p == "wireguard").unwrap();
        assert_eq!(extra["address"], "10.66.0.3/32");
        let cfg = server_config("wireguard", 51820,
            &[ServerUser { username: "a".into(), credential: "k".into(), extra: json!({}) }],
            "c2VydmVycHJpdmF0ZQ==").unwrap();
        assert_eq!(cfg["address"][0], "10.66.0.1/16");
        assert_eq!(cfg["peers"][0]["allowed_ips"][0], "10.66.0.2/32");
        // Client link must carry allowedips or several clients import
        // a routeless/AmneziaWG peer and the handshake never completes.
        let ctx = LinkCtx { host: "195.63.225.54", port: 25167,
            name: "🇨🇿 Czechia | WireGuard",
            wg_server_public: "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            transport: "", security: "", path: "", sni: "", insecure: false };
        let link = client_link("wireguard", "cHJpdmF0ZWtleQ==", extra, &ctx).unwrap();
        assert!(link.contains("allowedips=0.0.0.0%2F0%2C%3A%3A%2F0"), "{link}");
        assert!(link.contains("address=10.66.0.3%2F32"), "{link}");
        assert!(link.contains("mtu=1280"), "{link}");
        validate_link("wireguard", &link).unwrap();
        // Standard .conf form (the form that worked before).
        let conf = wireguard_client_config("cHJpdmF0ZWtleQ==", extra, &ctx);
        for needle in ["[Interface]", "PrivateKey = cHJpdmF0ZWtleQ==",
                       "Address = 10.66.0.3/32", "DNS = 1.1.1.1", "MTU = 1280",
                       "[Peer]", "Endpoint = 195.63.225.54:25167",
                       "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25"] {
            assert!(conf.contains(needle), "wg conf missing {needle}: {conf}");
        }
    }
    #[test]
    fn config_names_url_encoded_safely() {
        // Flag/country names must survive as a percent-encoded fragment.
        let ctx = LinkCtx { host: "example.com", port: 443,
            name: "🇨🇿 Czechia | VLESS", wg_server_public: "",
            transport: "", security: "", path: "", sni: "", insecure: false };
        let cred = uuid::Uuid::new_v4().to_string();
        let link = client_link("vless", &cred, &json!({}), &ctx).unwrap();
        assert!(link.contains("#%F0%9F%87%A8%F0%9F%87%BF%20Czechia%20%7C%20VLESS"), "{link}");
        validate_link("vless", &link).unwrap();
    }
    #[test]
    fn validation_rejects_garbage() {
        assert!(validate_link("vless", "vless://not-a-uuid@h:443").is_err());
        assert!(validate_link("trojan", "http://x").is_err());
        assert!(validate_server_config("vless", &json!({"type":"trojan","listen_port":443,"users":[]})).is_err());
    }
}
