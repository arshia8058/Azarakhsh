//! Protocol adapters: client link + server config generation, structural
//! validation, and a safe (fixed-argv, allowlisted, never-shell) command layer.
//! NOTE: generation/validation only — no proxy/VPN process is started here
//! except via the explicit admin service endpoint on a real deployment.
use crate::{audit, auth::AdminCtx, secrets, settings, ApiError, ApiResult};
use axum::{extract::{Path, State}, Extension, Json};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

// Hysteria2 removed by owner request: code kept disabled below, but it is
// not listed, generated, diagnosed or put in subscriptions.
pub const PROTOCOLS: [&str; 6] = [
    "vless", "vmess", "trojan", "shadowsocks", "wireguard", "mtproto",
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
    /// Hysteria2 cert SHA256 pin (64 hex); emitted as pinnedCA256 so
    /// Xray 26.2.6+ clients accept the self-signed core cert.
    pub pinned_ca256: &'a str,
    pub mtu: i64,
    pub keepalive: i64,
    pub dns: &'a str,
    pub up_mbps: i64,
    pub down_mbps: i64,
    /// Hysteria2 salamander obfs password; empty = no obfs params.
    pub obfs_password: &'a str,
    /// WireGuard-over-WebSocket tunnel enabled (adds guidance to .conf).
    pub wg_ws: bool,
    pub reality_public_key: &'a str,
    pub reality_short_id: &'a str,
}

/// Build a client config link for one protocol.
pub fn client_link(protocol: &str, credential: &str, extra: &Value, ctx: &LinkCtx) -> Result<String, String> {
    if ctx.host.is_empty() { return Err("host not configured".into()); }
    if !(1..=65535).contains(&ctx.port) { return Err("invalid port".into()); }
    let (h, p, name) = (ctx.host, ctx.port, urlencode(ctx.name));
    let transport = if ctx.transport.is_empty() { settings::default_transport(protocol) } else { ctx.transport };
    let security = if ctx.security.is_empty() { settings::default_security(protocol) } else { ctx.security };
    let path_q = if ctx.path.is_empty() { String::new() }
        else if transport == "grpc" { format!("&serviceName={}", urlencode(ctx.path.trim_start_matches('/'))) }
        else { format!("&path={}", urlencode(ctx.path)) };
    // WS clients need an explicit Host header value; without host=
    // several clients send the IP and CDN/reverse-proxy routing fails.
    let host_q = if matches!(transport, "ws" | "httpupgrade" | "xhttp") { format!("&host={}", urlencode(h)) } else { String::new() };
    // SNI only makes sense with TLS/Reality; emitting sni= with
    // security=none confuses strict parsers.
    let sni_q = if security == "tls" || security == "reality" {
        format!("&sni={}", urlencode(if ctx.sni.is_empty() { h } else { ctx.sni }))
    } else { String::new() };
    let reality_q = if security == "reality" {
        format!("&fp=chrome&pbk={}&sid={}", urlencode(ctx.reality_public_key), urlencode(ctx.reality_short_id))
    } else { String::new() };
    // Iran/DPI: a bare Go TLS ClientHello is fingerprinted and reset
    // on some ISPs (configs show -1ms while UDP WireGuard works).
    // fp=chrome (uTLS) makes the handshake look like Chrome; ws over
    // TLS must pin alpn=http/1.1 or some clients/proxies negotiate
    // h2 and the WebSocket upgrade dies.
    let fp_q = if security == "tls" { "&fp=chrome" } else { "" };
    let alpn_q = if security == "tls" && matches!(transport, "ws" | "httpupgrade" | "xhttp") {
        "&alpn=http%2F1.1"
    } else { "" };
    if protocol == "shadowsocks" {
        // SIP002: plain SS is tcp+none; SS-over-WebSocket rides the
        // v2ray-plugin (plugin=...), anything else would emit a link
        // no client can use, so fail loudly instead.
        if !matches!(transport, "tcp" | "ws") {
            return Err(format!("shadowsocks transport {transport} not supported (tcp/ws)"));
        }
        if !matches!(security, "none" | "tls") || (transport == "tcp" && security == "tls") {
            return Err("shadowsocks security must be none, or tls with ws transport".into());
        }
    }
    Ok(match protocol {
        "vless" => format!("vless://{credential}@{h}:{p}?encryption=none&security={security}&type={transport}{sni_q}{reality_q}{fp_q}{alpn_q}{host_q}{path_q}#{name}"),
        "vmess" => {
            let cfg = json!({"v":"2","ps":ctx.name,"add":h,"port":p.to_string(),"id":credential,
                // aid=0 selects VMess AEAD; scy must be explicit:
                // "auto" is resolved differently per client (some
                // pick none/chacha) and sing-box AEAD inbound then
                // rejects the header ("bad request"). aes-128-gcm is
                // supported by sing-box, Xray and v2rayNG alike
                // (verified locally sing-box<->sing-box and
                // Xray-client -> sing-box, ws transport).
                "aid":"0","scy":"aes-128-gcm","net":transport,"type":"none","host":h,"path":ctx.path,
                "tls": if security == "tls" { "tls" } else { "" },
                "sni": if security == "tls" { if ctx.sni.is_empty() { h } else { ctx.sni } } else { "" },
                "fp": if security == "tls" { "chrome" } else { "" },
                "alpn": if security == "tls" && transport == "ws" { "http/1.1" } else { "" }});
            format!("vmess://{}", B64.encode(cfg.to_string()))
        }
        "trojan" => format!("trojan://{}@{h}:{p}?security={security}&type={transport}{sni_q}{reality_q}{fp_q}{alpn_q}{host_q}{path_q}#{name}", urlencode(credential)),
        "shadowsocks" => {
            let method = extra.get("method").and_then(|v| v.as_str()).unwrap_or(SS_METHOD);
            let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{credential}"));
            if transport == "ws" {
                // Respect the DB inbound host/port/path: the plugin
                // dials h:p and upgrades path with Host=<sni|host>.
                // SIP003 option values escape ; = and backslash.
                let esc = |v: &str| v.replace('\\', "\\\\").replace(';', "\\;").replace('=', "\\=");
                let ws_host = if ctx.sni.is_empty() { h } else { ctx.sni };
                let ws_path = if ctx.path.is_empty() { "/" } else { ctx.path };
                let mut plugin = format!("v2ray-plugin;mode=websocket;host={};path={}",
                    esc(ws_host), esc(ws_path));
                if security == "tls" { plugin.push_str(";tls"); }
                format!("ss://{userinfo}@{h}:{p}/?plugin={}#{name}", urlencode(&plugin))
            } else {
                format!("ss://{userinfo}@{h}:{p}#{name}")
            }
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
            // Link advertises alpn=h3. Obfs params are emitted only
            // when an obfs_password is configured AND the core inbound
            // has the same salamander password — an obfs mismatch
            // (either side) makes the server silently drop packets.
            // Bandwidth: only emit upmbps/downmbps when configured.
            // Unset = BBR congestion control (better latency); setting
            // Brutal rates above the real link causes queueing delay
            // (~600ms ping) and loss, so never guess a rate here.
            let bw_q = match (ctx.up_mbps > 0, ctx.down_mbps > 0) {
                (true, true) => format!("&upmbps={}&downmbps={}", ctx.up_mbps, ctx.down_mbps),
                (true, false) => format!("&upmbps={}", ctx.up_mbps),
                (false, true) => format!("&downmbps={}", ctx.down_mbps),
                (false, false) => String::new(),
            };
            // Cert pin: Xray core 26.2.6+ blocks insecure/self-signed
            // nodes outright ("unencrypted connection") unless the link
            // carries pinnedCA256=<cert SHA256 fingerprint>. Emit it
            // alongside insecure=1 (pin replaces blind trust; insecure
            // stays for sing-box/Hiddify-style clients).
            let pin_q = match settings::normalize_pinned_ca256(ctx.pinned_ca256) {
                Some(pin) => format!("&pinnedCA256={pin}"),
                None => String::new(),
            };
            // Salamander obfs (Iran/DPI): hides QUIC fingerprint.
            let obfs_q = if ctx.obfs_password.is_empty() { String::new() }
                else { format!("&obfs=salamander&obfs-password={}", urlencode(ctx.obfs_password)) };
            format!("hysteria2://{}@{h}:{p}/?{sni_q}insecure={}&alpn=h3{pin_q}{bw_q}{obfs_q}#{name}",
                urlencode(credential), if ctx.insecure { 1 } else { 0 })
        }
        "wireguard" => {
            let address = extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32");
            // allowedips is mandatory for several clients (v2rayNG /
            // Hiddify / Amnezia-style parsers): without it they import
            // the peer with no routes (or as AmneziaWG obfs) and the
            // handshake never completes even though packets arrive.
            format!("wireguard://{}@{h}:{p}?publickey={}&address={}&allowedips={}&mtu={}&keepalive={}#{name}",
                urlencode(credential), urlencode(ctx.wg_server_public), urlencode(address),
                urlencode("0.0.0.0/0,::/0"),
                if ctx.mtu > 0 { ctx.mtu } else { 1280 },
                if ctx.keepalive > 0 { ctx.keepalive } else { 25 })
        }
        "mtproto" => {
            // mtg FakeTLS mode requires secret = ee + 32hex +
            // hex(SNI domain); a bare 32hex secret only works in plain
            // mode and Telegram silently fails against a FakeTLS core.
            // When an SNI is configured, emit the FakeTLS form.
            let secret = mtproto_full_secret(credential, ctx.sni);
            format!("tg://proxy?server={h}&port={p}&secret={secret}")
        }
        _ => return Err(format!("unknown protocol {protocol}")),
    })
}

/// WireGuard client config file text (in addition to the link form).
pub fn wireguard_client_config(credential: &str, extra: &Value, ctx: &LinkCtx) -> String {
    let address = extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32");
    // WG-over-WebSocket (Iran): plain WG UDP is blocked/fingerprinted
    // on some ISPs. With wg_ws on, run a local wstunnel client and
    // point Endpoint at it; the server WS endpoint forwards to WG.
    let ws_note = if ctx.wg_ws {
        format!("# Vireon WG-over-WebSocket enabled: wstunnel client -L udp://127.0.0.1:{}:{}:{} wss://{}/{} \n# then set Endpoint = 127.0.0.1:{} below.\n",
            ctx.port, ctx.host, ctx.port, ctx.host,
            if ctx.path.is_empty() { "wg-ws" } else { ctx.path.trim_start_matches('/') }, ctx.port)
    } else { String::new() };
    format!("{ws_note}[Interface]\nPrivateKey = {credential}\nAddress = {address}\nDNS = {}\nMTU = {}\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = {}\n",
        if ctx.dns.is_empty() { "1.1.1.1" } else { ctx.dns },
        if ctx.mtu > 0 { ctx.mtu } else { 1280 },
        ctx.wg_server_public, ctx.host, ctx.port,
        if ctx.keepalive > 0 { ctx.keepalive } else { 25 })
}

/// Full MTProto secret for links/mtg: FakeTLS `ee<32hex><hex(sni)>`
/// when an SNI is set, else the plain 32hex secret.
pub fn mtproto_full_secret(secret: &str, sni: &str) -> String {
    if sni.is_empty() { secret.to_string() } else {
        format!("ee{secret}{}", sni.bytes().map(|b| format!("{b:02x}")).collect::<String>())
    }
}

/// Ready-to-use mtg v2 config.toml. Sponsor channel appears only via
/// adtag (bound to the channel in @MTProxybot); without adtag no
/// sponsor line is emitted — never claim a sponsor that is not set.
pub fn mtg_config_toml(port: i64, full_secret: &str, adtag: &str) -> String {
    let mut out = format!("secret = \"{full_secret}\"\nbind-to = \"0.0.0.0:{port}\"\n");
    if settings::valid_adtag(adtag) {
        out.push_str(&format!("adtag = \"{}\"\n", adtag.to_ascii_lowercase()));
    }
    out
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
    server_config_with_settings(protocol, port, users, wg_server_private, None)
}

/// Server config honoring stored transport/path/security/bandwidth.
/// Previously this ignored settings entirely: a WS client link pointed
/// at a plain-TCP inbound (silent handshake failure). Now ws/grpc
/// transports and tls on/off match what client_link emits.
pub fn server_config_with_settings(protocol: &str, port: i64, users: &[ServerUser],
    wg_server_private: &str, ps: Option<&settings::ProtocolSettings>)
    -> Result<Value, String>
{
    if !(1..=65535).contains(&port) { return Err("invalid port".into()); }
    let base = |ty: &str| json!({"type": ty, "tag": format!("{ty}-in"),
        "listen": "::", "listen_port": port});
    let mut cfg = match protocol {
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
        "mtproto" => {
            // mtg serves ONE shared secret (+ optional sponsor adtag);
            // a per-user users[] list is a shape no MTProto core reads.
            let (secret, adtag, sponsor) = match ps {
                Some(ps) => (ps.mtproto_secret.clone(), ps.adtag.clone(), ps.sponsor_channel.clone()),
                None => (String::new(), String::new(), String::new()),
            };
            let sni = ps.map(|p| p.sni.clone()).unwrap_or_default();
            let full = mtproto_full_secret(&secret, &sni);
            json!({"type": "mtproto", "tag": "mtproto-in", "listen": "::", "listen_port": port,
                "engine": "mtg", "secret": full, "sni": sni,
                "adtag": adtag, "sponsor_channel": sponsor,
                "sponsor_active": settings::valid_adtag(&adtag),
                "mtg_config_toml": mtg_config_toml(port, &full, &adtag) })
        }
        _ => return Err(format!("unknown protocol {protocol}")),
    };
    if let Some(ps) = ps {
        match protocol {
            "vless" | "vmess" | "trojan" => {
                match ps.transport.as_str() {
                    "ws" => cfg["transport"] = json!({"type": "ws",
                        "path": if ps.path.is_empty() { "/".to_string() } else { ps.path.clone() }}),
                    "grpc" => cfg["transport"] = json!({"type": "grpc",
                        "service_name": ps.path.trim_start_matches('/').to_string()}),
                    "httpupgrade" => cfg["transport"] = json!({"type": "httpupgrade",
                        "host": ps.host, "path": if ps.path.is_empty() { "/".to_string() } else { ps.path.clone() }}),
                    "xhttp" => return Err("xhttp requires xray core (use /api/inbounds/config?engine=xray)".into()),
                    "tcp" | "" => {}
                    other => return Err(format!("unsupported transport {other}")),
                }
                if ps.security == "none" { cfg.as_object_mut().map(|o| o.remove("tls")); }
                else if !ps.sni.is_empty() { cfg["tls"]["server_name"] = json!(ps.sni); }
            }
            "hysteria2" => {
                // 0 = omit => BBR. Only pin Brutal rates when the
                // admin measured the link; guessed rates inflate ping.
                if ps.up_mbps > 0 { cfg["up_mbps"] = json!(ps.up_mbps); }
                if ps.down_mbps > 0 { cfg["down_mbps"] = json!(ps.down_mbps); }
                // Salamander obfs must match the client link exactly.
                if !ps.obfs_password.is_empty() {
                    cfg["obfs"] = json!({"type": "salamander", "password": ps.obfs_password});
                }
            }
            "wireguard" => { cfg["mtu"] = json!(ps.mtu); }
            "shadowsocks" => { cfg["network"] = json!("tcp"); }
            _ => {}
        }
    }
    Ok(cfg)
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
            if rest.contains("obfs=") {
                if !rest.contains("obfs=salamander") {
                    return Err("hysteria2 obfs must be salamander".into());
                }
                let pw = rest.split("obfs-password=").nth(1)
                    .map(|v| v.split(['&', '#']).next().unwrap_or("")).unwrap_or("");
                if pw.is_empty() { return Err("hysteria2 obfs-password missing".into()); }
            } else if rest.contains("obfs-password=") {
                return Err("hysteria2 obfs-password without obfs=salamander".into());
            }
            if let Some(pin) = rest.split("pinnedCA256=").nth(1) {
                let pin = pin.split(['&', '#']).next().unwrap_or("");
                if settings::normalize_pinned_ca256(pin).is_none() {
                    return Err("hysteria2 pinnedCA256 must be 64 hex chars".into());
                }
            }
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
    if protocol == "mtproto" {
        // mtg: one shared secret + ready TOML; never per-user secrets.
        if cfg.get("engine").and_then(|v| v.as_str()) != Some("mtg") {
            return Err("mtproto engine must be mtg".into());
        }
        let toml = cfg.get("mtg_config_toml").and_then(|v| v.as_str()).unwrap_or("");
        if !toml.contains("secret = \"") || !toml.contains("bind-to = \"0.0.0.0:") {
            return Err("mtproto mtg_config_toml missing secret/bind-to".into());
        }
        if cfg.get("users").is_some() {
            return Err("mtproto config must not carry per-user entries".into());
        }
    } else if protocol == "wireguard" {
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
    #[serde(alias = "pinnedCA256")]
    pub pinned_ca256: Option<String>,
    pub enabled: Option<bool>,
    pub mtu: Option<i64>,
    pub keepalive: Option<i64>,
    pub dns: Option<String>,
    pub up_mbps: Option<i64>,
    pub down_mbps: Option<i64>,
    #[serde(alias = "obfs-password")]
    pub obfs_password: Option<String>,
    pub wg_ws: Option<bool>,
    /// MTProto sponsor adtag (@MTProxybot); "" clears.
    pub adtag: Option<String>,
    /// MTProto sponsor channel display name/@username; "" clears.
    pub sponsor_channel: Option<String>,
    /// MTProto shared secret rotation (32 hex); omit = keep.
    pub mtproto_secret: Option<String>,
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
    let pinned_ca256 = pick(nested.pinned_ca256, body.flat.pinned_ca256);
    let mtu = nested.mtu.or(body.flat.mtu);
    let keepalive = nested.keepalive.or(body.flat.keepalive);
    let dns = pick(nested.dns, body.flat.dns);
    let up_mbps = nested.up_mbps.or(body.flat.up_mbps);
    let down_mbps = nested.down_mbps.or(body.flat.down_mbps);
    let obfs_password = pick(nested.obfs_password, body.flat.obfs_password);
    let wg_ws = nested.wg_ws.or(body.flat.wg_ws);
    let adtag = pick(nested.adtag, body.flat.adtag);
    let sponsor_channel = pick(nested.sponsor_channel, body.flat.sponsor_channel);
    let mtproto_secret = pick(nested.mtproto_secret, body.flat.mtproto_secret);

    let sync = (enabled, port, transport.clone(), security.clone(), path.clone(), host.clone(), sni.clone());
    let pool = state.pool().await;
    if let Some(en) = enabled {
        settings::set(&pool, &format!("proto_{protocol}_enabled"), if en { "1" } else { "0" }).await?;
    }
    if let Some(port) = port {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
        settings::set(&pool, &format!("port_{protocol}"), &port.to_string()).await?;
    }
    // Allowlist per protocol: free-form values produced silently
    // broken links (e.g. transport=ws on hysteria2, security=banana).
    let allowed_transports: &[&str] = match protocol.as_str() {
        "vless" | "vmess" | "trojan" => &["tcp", "ws", "grpc", "httpupgrade", "xhttp"],
        "shadowsocks" => &["tcp", "ws"],
        "wireguard" => &["udp"],
        _ => &["tcp"],
    };
    let allowed_security: &[&str] = match protocol.as_str() {
        "vless" => &["none", "tls", "reality"],
        "vmess" | "trojan" => &["none", "tls", "reality"],
        "shadowsocks" => &["none", "tls"],
        _ => &["none"],
    };
    for (key, value, allowed) in [("transport", transport, allowed_transports),
                                  ("security", security, allowed_security)] {
        if let Some(v) = value {
            let v = v.trim();
            if !v.is_empty() && !allowed.contains(&v) {
                return Err(ApiError::bad(format!(
                    "invalid {key} for {protocol}: allowed {}", allowed.join("/"))));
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
    if let Some(v) = pinned_ca256 {
        let v = v.trim();
        if v.is_empty() {
            settings::set(&pool, &format!("proto_{protocol}_pinned_ca256"), "").await?;
        } else {
            let pin = settings::normalize_pinned_ca256(v).ok_or_else(||
                ApiError::bad("pinned_ca256 must be a SHA256 fingerprint (64 hex chars)"))?;
            settings::set(&pool, &format!("proto_{protocol}_pinned_ca256"), &pin).await?;
        }
    }
    for (key, value, lo, hi) in [("mtu", mtu, 576, 9000), ("keepalive", keepalive, 0, 300),
                                 ("up_mbps", up_mbps, 0, 10000), ("down_mbps", down_mbps, 0, 10000)] {
        if let Some(v) = value {
            if !(lo..=hi).contains(&v) { return Err(ApiError::bad(format!("{key} out of range"))); }
            settings::set(&pool, &format!("proto_{protocol}_{key}"), &v.to_string()).await?;
        }
    }
    if let Some(v) = dns {
        let v = v.trim();
        if !v.is_empty() && v.parse::<std::net::IpAddr>().is_err() {
            return Err(ApiError::bad("dns must be an IP address"));
        }
        settings::set(&pool, &format!("proto_{protocol}_dns"), v).await?;
    }
    if let Some(v) = obfs_password {
        let v = v.trim();
        if v.len() > 128 || v.contains(char::is_whitespace) {
            return Err(ApiError::bad("invalid obfs_password"));
        }
        // Encrypted at rest when a server key is configured.
        let stored = secrets::encrypt_secret(v).map_err(ApiError::internal)?;
        settings::set(&pool, &format!("proto_{protocol}_obfs_password"), &stored).await?;
    }
    if let Some(v) = wg_ws {
        settings::set(&pool, &format!("proto_{protocol}_wg_ws"),
            if v { "1" } else { "0" }).await?;
    }
    if let Some(v) = adtag {
        let v = v.trim();
        if !v.is_empty() && !settings::valid_adtag(v) {
            return Err(ApiError::bad("adtag must be 32 hex chars (from @MTProxybot)"));
        }
        settings::set(&pool, &format!("proto_{protocol}_adtag"),
            &v.to_ascii_lowercase()).await?;
    }
    if let Some(v) = sponsor_channel {
        let v = v.trim();
        if v.len() > 64 || v.contains(char::is_whitespace) {
            return Err(ApiError::bad("invalid sponsor_channel"));
        }
        settings::set(&pool, &format!("proto_{protocol}_sponsor_channel"), v).await?;
    }
    if let Some(v) = mtproto_secret {
        let v = v.trim();
        if !settings::valid_mtproto_secret(v) {
            return Err(ApiError::bad("mtproto_secret must be 32 hex chars"));
        }
        let stored = secrets::encrypt_secret(&v.to_ascii_lowercase())
            .map_err(ApiError::internal)?;
        settings::set(&pool, &format!("proto_{protocol}_secret"), &stored).await?;
    }
    // Keep the seeded/default inbound in sync with legacy protocol
    // settings so links reflect either UI.
    if crate::inbounds::INBOUND_PROTOCOLS.contains(&protocol.as_str()) {
        let (en, port, transport, security, path, host, sni) = sync;
        let _ = sqlx::query("UPDATE inbounds SET enabled=COALESCE(?,enabled),port=COALESCE(?,port),transport=COALESCE(NULLIF(?,''),transport),security=COALESCE(NULLIF(?,''),security),path=COALESCE(?,path),host=COALESCE(?,host),sni=COALESCE(?,sni),updated_at=? WHERE id=(SELECT MIN(id) FROM inbounds WHERE protocol=?)")
            .bind(en.map(|v| if v {1} else {0})).bind(port).bind(transport).bind(security)
            .bind(path).bind(host).bind(sni).bind(crate::now()).bind(&protocol)
            .execute(&pool).await;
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
    // Decrypt only for core config generation; failure is a clear
    // error, never ciphertext/empty credentials in the config.
    let mut users: Vec<ServerUser> = Vec::new();
    for r in &rows {
        let credential = secrets::decrypt_secret(&r.get::<String, _>("credential"))
            .map_err(|e| ApiError::internal(format!("credential for {protocol}: {e}")))?;
        users.push(ServerUser {
            username: r.get("username"), credential,
            extra: serde_json::from_str(&r.get::<String, _>("extra_json")).unwrap_or(json!({})),
        });
    }
    let wg_priv = if protocol == "wireguard" {
        settings::wg_server_private(&pool).await.map_err(ApiError::internal)?
    } else { String::new() };
    let ps = settings::protocol_settings(&map, &protocol);
    let cfg = server_config_with_settings(&protocol, port, &users, &wg_priv, Some(&ps)).map_err(ApiError::bad)?;
    validate_server_config(&protocol, &cfg).map_err(ApiError::internal)?;
    // Never hand the WG server private key back over the API.
    let mut public = cfg.clone();
    if protocol == "wireguard" { public["private_key"] = json!("***"); }
    let mut body = json!({"protocol": protocol, "config": public});
    if protocol == "mtproto" {
        body["mtg_config_toml"] = body["config"]["mtg_config_toml"].clone();
    }
    Ok(Json(body))
}

/// GET /api/protocols/diagnostics — per-protocol real state: settings,
/// service, last health-check result (persisted by health-check:
/// last_checked/status/latency/error), and config warnings that would
/// silently break clients. No credentials are included.
pub async fn diagnostics(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let global_host = map.get("host").cloned().unwrap_or_default();
    let items: Vec<Value> = PROTOCOLS.iter().map(|p| {
        let ps = settings::protocol_settings(&map, p);
        let host = if ps.host.is_empty() { global_host.clone() } else { ps.host.clone() };
        let mut warnings: Vec<String> = vec![];
        if host.is_empty() || host == "example.com" {
            warnings.push("host not configured (example.com): client links cannot connect".into());
        }
        if *p == "hysteria2" && host.parse::<std::net::IpAddr>().is_ok() && ps.sni.is_empty() {
            warnings.push("hysteria2 host is an IP with no SNI: set sni to the cert name".into());
        }
        if *p == "hysteria2" && ps.insecure && ps.pinned_ca256.is_empty() {
            warnings.push("hysteria2 insecure without pinnedCA256: Xray 26.2.6+ clients block self-signed nodes; set pinned_ca256 to the core cert SHA256 fingerprint".into());
        }
        if *p == "hysteria2" && (ps.up_mbps > 0 || ps.down_mbps > 0) {
            warnings.push("hysteria2 Brutal bandwidth pinned: rates above the real link inflate ping; 0 = BBR".into());
        }
        if *p == "hysteria2" && ps.obfs_password.is_empty() {
            warnings.push("hysteria2 obfs off: QUIC fingerprint visible to DPI; set obfs_password (salamander) on DPI-heavy networks (Iran) and the same password on the core inbound".into());
        }
        if *p == "wireguard" && ps.wg_ws {
            warnings.push("wireguard wg_ws on: requires server-side WebSocket tunnel endpoint (wstunnel) forwarding to the WG UDP port; plain UDP endpoint alone will not connect".into());
        }
        if *p == "mtproto" && ps.mtproto_secret.is_empty() {
            warnings.push("mtproto shared secret not configured: tg:// links cannot match the mtg core".into());
        }
        if *p == "mtproto" && !ps.sponsor_channel.is_empty() && ps.adtag.is_empty() {
            warnings.push("sponsor channel set but no adtag: Telegram will not show it until the @MTProxybot adtag is saved".into());
        }
        if *p == "mtproto" && ps.sni.is_empty() {
            warnings.push("mtproto has no SNI: plain secret form; set sni for mtg FakeTLS cores".into());
        }
        if matches!(*p, "vless" | "vmess" | "trojan" | "shadowsocks") && ps.transport == "ws" && ps.path.is_empty() {
            warnings.push("ws transport with empty path: reverse proxies usually need a path".into());
        }
        let get = |k: &str| map.get(&format!("diag_{p}_{k}")).cloned().unwrap_or_default();
        json!({
            "protocol": p, "enabled": ps.enabled, "host": host, "port": ps.port,
            "transport": ps.transport, "security": ps.security, "path": ps.path,
            "sni": ps.sni, "insecure": ps.insecure, "pinned_ca256": ps.pinned_ca256,
            "mtu": ps.mtu, "keepalive": ps.keepalive, "dns": ps.dns,
            "up_mbps": ps.up_mbps, "down_mbps": ps.down_mbps,
            "obfs_enabled": !ps.obfs_password.is_empty(), "wg_ws": ps.wg_ws,
            "service": service_for(p),
            "core_status": if get("status").is_empty() { "unknown".to_string() } else { get("status") },
            "last_checked": get("last_checked").parse::<i64>().unwrap_or(0),
            "last_latency_ms": get("latency_ms").parse::<f64>().ok(),
            "last_error": if get("error").is_empty() { Value::Null } else { json!(get("error")) },
            "test_type": if get("test_type").is_empty() { Value::Null } else { json!(get("test_type")) },
            "warnings": warnings,
        })
    }).collect();
    Ok(Json(json!({"items": items})))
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
    fn all_six_protocols_generate_and_validate() {
        let creds = generate_credentials(7);
        assert_eq!(creds.len(), 6);
        for (proto, cred, extra) in &creds {
            let ctx = LinkCtx { host: "example.com", port: settings::default_port(proto),
                name: "alice", wg_server_public: "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                transport: "", security: "", path: "", sni: "", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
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
        let expect = ["vless://", "vmess://", "trojan://", "ss://", "wireguard://", "tg://proxy?"];
        for ((proto, cred, extra), pre) in creds.iter().zip(expect) {
            let ctx = LinkCtx { host: "h.example.com", port: 443, name: "bob", wg_server_public: "AAAA",
                transport: "", security: "", path: "", sni: "", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
            assert!(client_link(proto, cred, extra, &ctx).unwrap().starts_with(pre), "{proto}");
        }
    }
    #[test]
    fn ws_tls_links_carry_chrome_fp_and_http11_alpn() {
        // Iran/DPI: ws/tls links need fp=chrome + alpn=http/1.1 or
        // strict clients/ISPs reset them (-1ms) while WG works.
        for proto in ["vless", "trojan"] {
            let ctx = LinkCtx { host: "panel.example.com", port: 443, name: "bob",
                wg_server_public: "", transport: "ws", security: "tls",
                path: "/vireon-ws", sni: "", insecure: false, pinned_ca256: "",
                mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
                obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
            let cred = if proto == "vless" { "11111111-2222-3333-4444-555555555555" } else { "secretpw" };
            let link = client_link(proto, cred, &json!({}), &ctx).unwrap();
            for want in ["security=tls", "type=ws", "sni=panel.example.com",
                         "host=panel.example.com", "path=%2Fvireon-ws",
                         "fp=chrome", "alpn=http%2F1.1"] {
                assert!(link.contains(want), "{proto} missing {want}: {link}");
            }
        }
        let ctx = LinkCtx { host: "panel.example.com", port: 443, name: "bob",
            wg_server_public: "", transport: "ws", security: "tls",
            path: "/vireon-ws", sni: "", insecure: false, pinned_ca256: "",
            mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
            obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
        let link = client_link("vmess", "11111111-2222-3333-4444-555555555555", &json!({}), &ctx).unwrap();
        let cfg: Value = serde_json::from_slice(
            &B64.decode(link.trim_start_matches("vmess://")).unwrap()).unwrap();
        // VMess AEAD contract with sing-box core: aid=0 + explicit
        // aes-128-gcm (scy=auto/none resolved inconsistently by
        // clients and sing-box rejected the header).
        assert_eq!(cfg["aid"], "0");
        assert_eq!(cfg["scy"], "aes-128-gcm");
        assert_eq!(cfg["net"], "ws");
        let server = server_config("vmess", 11002,
            &[ServerUser { username: "a".into(),
                credential: "11111111-2222-3333-4444-555555555555".into(),
                extra: json!({}) }], "").unwrap();
        // sing-box spelling is alterId; alter_id is an unknown field
        // and sing-box refuses to start (verified with sing-box check).
        assert_eq!(server["users"][0]["alterId"], 0);
        assert!(server["users"][0].get("alter_id").is_none());
        assert_eq!(cfg["fp"], "chrome");
        assert_eq!(cfg["alpn"], "http/1.1");
        assert_eq!(cfg["host"], "panel.example.com");
        assert_eq!(cfg["sni"], "panel.example.com");
        assert_eq!(cfg["path"], "/vireon-ws");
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
        let ctx = LinkCtx { host: "203.0.113.10", port: 25167,
            name: "🇨🇿 Czechia | Hysteria2", wg_server_public: "",
            transport: "", security: "", path: "",
            sni: "panel.example.com", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(link.contains("insecure=1"), "{link}");
        assert!(link.contains("sni=panel.example.com"), "{link}");
        assert!(!link.contains("sni=203.0.113.10"), "{link}");
        assert!(link.contains("alpn=h3"), "{link}");
        assert!(!link.contains("obfs"), "{link}");
        validate_link("hysteria2", &link).unwrap();
        // IP host without SNI setting: no bogus IP SNI is emitted.
        let ctx = LinkCtx { sni: "", ..ctx };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(!link.contains("sni="), "{link}");
        assert!(link.contains("insecure=1"), "{link}");
        // Cert pin: Xray 26.2.6+ blocks insecure nodes without
        // pinnedCA256; pin is emitted alongside insecure=1, normalized
        // to lowercase hex, and validate_link rejects a bad pin.
        let pin = "AB".repeat(32);
        let ctx = LinkCtx { sni: "panel.example.com",
            pinned_ca256: &pin, ..ctx };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(link.contains("insecure=1"), "{link}");
        assert!(link.contains(&format!("pinnedCA256={}", "ab".repeat(32))), "{link}");
        validate_link("hysteria2", &link).unwrap();
        assert!(validate_link("hysteria2",
            "hysteria2://pw@h:443/?insecure=1&pinnedCA256=xyz#n").is_err());
        assert!(validate_link("hysteria2",
            &format!("hysteria2://pw@h:443/?insecure=1&pinnedCA256={}#n", "a".repeat(63))).is_err());
        // Invalid stored pin is omitted, never emitted broken.
        let ctx = LinkCtx { pinned_ca256: "not-a-pin", ..ctx };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(!link.contains("pinnedCA256"), "{link}");
        // Real cert mode: hostname host + insecure off.
        let ctx = LinkCtx { host: "vpn.example.com", sni: "", insecure: false, ..ctx };
        let link = client_link("hysteria2", "secretpw", &json!({}), &ctx).unwrap();
        assert!(link.contains("sni=vpn.example.com"), "{link}");
        assert!(link.contains("insecure=0"), "{link}");
    }
    #[test]
    fn hysteria2_obfs_salamander_iran() {
        // Iran/DPI: obfs password set => link + server config carry
        // salamander; unset => no obfs params (mismatch drops packets).
        let base = LinkCtx { host: "203.0.113.10", port: 25167, name: "x",
            wg_server_public: "", transport: "", security: "", path: "",
            sni: "panel.example.com", insecure: true, pinned_ca256: "",
            mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
            obfs_password: "s3cret obfs", wg_ws: false, reality_public_key: "", reality_short_id: "" };
        let link = client_link("hysteria2", "pw", &json!({}), &base).unwrap();
        assert!(link.contains("&obfs=salamander&obfs-password=s3cret%20obfs"), "{link}");
        validate_link("hysteria2", &link).unwrap();
        assert!(validate_link("hysteria2",
            "hysteria2://pw@h:443/?insecure=1&obfs=salamander#n").is_err());
        assert!(validate_link("hysteria2",
            "hysteria2://pw@h:443/?insecure=1&obfs=other&obfs-password=x#n").is_err());
        assert!(validate_link("hysteria2",
            "hysteria2://pw@h:443/?insecure=1&obfs-password=x#n").is_err());
        let mut map = std::collections::HashMap::new();
        map.insert("proto_hysteria2_obfs_password".to_string(), "s3cret".to_string());
        let ps = settings::protocol_settings(&map, "hysteria2");
        let cfg = server_config_with_settings("hysteria2", 25167,
            &[ServerUser { username: "a".into(), credential: "pw".into(), extra: json!({}) }],
            "", Some(&ps)).unwrap();
        assert_eq!(cfg["obfs"]["type"], "salamander");
        assert_eq!(cfg["obfs"]["password"], "s3cret");
        // WG-over-WebSocket guidance appears in .conf only when enabled.
        let ctx = LinkCtx { host: "panel.example.com", port: 25167, name: "x",
            wg_server_public: "AAAA", transport: "", security: "", path: "/wg-ws",
            sni: "", insecure: false, pinned_ca256: "", mtu: 1280, keepalive: 25,
            dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: true, reality_public_key: "", reality_short_id: "" };
        let conf = wireguard_client_config("cHJpdmF0ZWtleQ==",
            &json!({"address": "10.66.0.3/32"}), &ctx);
        assert!(conf.contains("WG-over-WebSocket"), "{conf}");
        assert!(conf.contains("wss://panel.example.com/wg-ws"), "{conf}");
        let mut map = std::collections::HashMap::new();
        map.insert("proto_wireguard_wg_ws".to_string(), "1".to_string());
        assert!(settings::protocol_settings(&map, "wireguard").wg_ws);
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
        let ctx = LinkCtx { host: "203.0.113.10", port: 25167,
            name: "🇨🇿 Czechia | WireGuard",
            wg_server_public: "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            transport: "", security: "", path: "", sni: "", insecure: false, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
        let link = client_link("wireguard", "cHJpdmF0ZWtleQ==", extra, &ctx).unwrap();
        assert!(link.contains("allowedips=0.0.0.0%2F0%2C%3A%3A%2F0"), "{link}");
        assert!(link.contains("address=10.66.0.3%2F32"), "{link}");
        assert!(link.contains("mtu=1280"), "{link}");
        validate_link("wireguard", &link).unwrap();
        // Standard .conf form (the form that worked before).
        let conf = wireguard_client_config("cHJpdmF0ZWtleQ==", extra, &ctx);
        for needle in ["[Interface]", "PrivateKey = cHJpdmF0ZWtleQ==",
                       "Address = 10.66.0.3/32", "DNS = 1.1.1.1", "MTU = 1280",
                       "[Peer]", "Endpoint = 203.0.113.10:25167",
                       "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25"] {
            assert!(conf.contains(needle), "wg conf missing {needle}: {conf}");
        }
    }
    #[test]
    fn config_names_url_encoded_safely() {
        // Flag/country names must survive as a percent-encoded fragment.
        let ctx = LinkCtx { host: "example.com", port: 443,
            name: "🇨🇿 Czechia | VLESS", wg_server_public: "",
            transport: "", security: "", path: "", sni: "", insecure: false, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
        let cred = uuid::Uuid::new_v4().to_string();
        let link = client_link("vless", &cred, &json!({}), &ctx).unwrap();
        assert!(link.contains("#%F0%9F%87%A8%F0%9F%87%BF%20Czechia%20%7C%20VLESS"), "{link}");
        validate_link("vless", &link).unwrap();
    }
    #[test]
    #[test]
    fn mtg_toml_sponsor_only_with_adtag() {
        let full = mtproto_full_secret("0123456789abcdef0123456789abcdef", "dl.google.com");
        assert!(full.starts_with("ee0123456789abcdef0123456789abcdef"));
        let no = mtg_config_toml(25167, &full, "");
        assert!(no.contains("bind-to = \"0.0.0.0:25167\"") && !no.contains("adtag"));
        let yes = mtg_config_toml(25167, &full, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(yes.contains("adtag = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""));
    }
    fn audit_mtproto_faketls_hy2_bw_ws_server_config() {
        let base = LinkCtx { host: "203.0.113.10", port: 25167, name: "x",
            wg_server_public: "", transport: "", security: "", path: "",
            sni: "dl.google.com", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25,
            dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "" };
        let link = client_link("mtproto", "0123456789abcdef0123456789abcdef",
            &json!({}), &base).unwrap();
        // ee + 32hex + hex("dl.google.com")
        assert!(link.contains("secret=ee0123456789abcdef0123456789abcdef646c2e676f6f676c652e636f6d"), "{link}");
        // HY2: no bw params by default (BBR), params when configured.
        let link = client_link("hysteria2", "pw", &json!({}), &base).unwrap();
        assert!(!link.contains("mbps"), "{link}");
        let ctx = LinkCtx { up_mbps: 50, down_mbps: 100, ..base };
        let link = client_link("hysteria2", "pw", &json!({}), &ctx).unwrap();
        assert!(link.contains("upmbps=50") && link.contains("downmbps=100"), "{link}");
        // WS server config must match WS client link.
        let mut map = std::collections::HashMap::new();
        map.insert("proto_vless_transport".to_string(), "ws".to_string());
        map.insert("proto_vless_path".to_string(), "/vireon-vless".to_string());
        let ps = settings::protocol_settings(&map, "vless");
        let cfg = server_config_with_settings("vless", 443,
            &[ServerUser { username: "a".into(),
                credential: uuid::Uuid::new_v4().to_string(), extra: json!({}) }],
            "", Some(&ps)).unwrap();
        assert_eq!(cfg["transport"]["type"], "ws");
        assert_eq!(cfg["transport"]["path"], "/vireon-vless");
    }
    #[test]
    fn validation_rejects_garbage() {
        assert!(validate_link("vless", "vless://not-a-uuid@h:443").is_err());
        assert!(validate_link("trojan", "http://x").is_err());
        assert!(validate_server_config("vless", &json!({"type":"trojan","listen_port":443,"users":[]})).is_err());
    }
}
