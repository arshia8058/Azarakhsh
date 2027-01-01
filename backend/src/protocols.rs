//! Protocol adapters: client link + server config generation, structural
//! validation, and a safe (fixed-argv, allowlisted, never-shell) command layer.
//! NOTE: generation/validation only — no proxy/VPN process is started here
//! except via the explicit admin service endpoint on a real deployment.
use crate::{audit, auth::AdminCtx, secrets, settings, ApiError, ApiResult};
use axum::{extract::{Path, State}, Extension, Json};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

// Hysteria2 was removed 2026-12-20 and re-added gated (like
// Sudoku): default OFF + unverified, links withheld from
// subscriptions until an admin confirms a real phone test
// (proto_hysteria2_verified). Not in INBOUND_PROTOCOLS CRUD.
pub const PROTOCOLS: [&str; 8] = [
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2",
    "wireguard", "mtproto", "sudoku",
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
        // Sudoku split key is derived from the panel master key
        // (ensure_sudoku_user_credential) once the user/protocol is
        // enabled; empty here means "not derived yet", never a link.
        ("sudoku".into(), String::new(), json!({})),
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
    /// Explicit xhttp mode from the inbound (link and xray server
    /// must agree byte-for-byte); empty = derive from front kind.
    pub xhttp_mode: &'a str,
}

/// xhttp mode for client links: packet-up only behind a CDN/tunnel
/// front on :443 (streaming request bodies get buffered there);
/// a direct front (VIREON_FRONT_PORT != 443) keeps auto, matching
/// the xray sidecar mode from inbounds::xhttp_mode_with.
pub fn xhttp_link_mode(front_domain: bool, front_port: i64) -> &'static str {
    if front_domain && front_port == 443 { "packet-up" } else { "auto" }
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
    let ws_host = if h.parse::<std::net::IpAddr>().is_ok() && !ctx.sni.is_empty() { ctx.sni } else { h };
    let host_q = if matches!(transport, "ws" | "httpupgrade" | "xhttp") { format!("&host={}", urlencode(ws_host)) } else { String::new() };
    // SNI only makes sense with TLS/Reality; emitting sni= with
    // security=none confuses strict parsers.
    let sni_q = if security == "tls" || security == "reality" {
        format!("&sni={}", urlencode(if ctx.sni.is_empty() { h } else { ctx.sni }))
    } else { String::new() };
    let reality_q = if security == "reality" {
        format!("{}&fp=chrome&pbk={}&sid={}", if protocol=="vless" && transport=="tcp" {"&flow=xtls-rprx-vision"} else {""}, urlencode(ctx.reality_public_key), urlencode(ctx.reality_short_id))
    } else { String::new() };
    // Iran/DPI: a bare Go TLS ClientHello is fingerprinted and reset
    // on some ISPs (configs show -1ms while UDP WireGuard works).
    // fp=chrome (uTLS) makes the handshake look like Chrome; ws/
    // httpupgrade over TLS must pin alpn=http/1.1 or some
    // clients/proxies negotiate h2 and the upgrade dies.
    let fp_q = if security == "tls" { "&fp=chrome" } else { "" };
    // grpc and xhttp ride HTTP/2: pin alpn=h2 or strict
    // clients/servers negotiate http/1.1 and the h2 stream dies
    // behind nginx/CDN.
    let alpn_q = if security == "tls" && matches!(transport, "ws" | "httpupgrade") {
        "&alpn=http%2F1.1"
    } else if security == "tls" && matches!(transport, "grpc" | "xhttp") {
        "&alpn=h2"
    } else { "" };
    // grpc gun mode is what nginx grpc_pass + sing-box expect;
    // vless packetEncoding=xudp carries UDP (DNS/QUIC) over the
    // TCP transport instead of leaking/failing on filtered UDP.
    let xudp_q = if transport=="ws" { "" } else { "&packetEncoding=xudp" };
    let grpc_q = if transport == "grpc" { "&mode=gun" } else { "" };
    // xhttp clients default mode varies; pin it so the link matches
    // the xray sidecar server config (xhttp_mode extra / backfill).
    // CDN front (VIREON_FRONT_DOMAIN on :443): packet-up. Direct
    // front (VIREON_FRONT_PORT != 443) or no front: auto.
    let mode_q = if transport == "xhttp" {
        // The inbound's own mode wins: behind nginx the xray
        // sidecar serves packet-up (see inbounds::xray_inbound),
        // and an IP-mode (security=none) auto client would pick
        // stream-up and never match it. Env-derived mode is only
        // a fallback for legacy protocol-settings links.
        match ctx.xhttp_mode {
            "packet-up" => "&mode=packet-up",
            "stream-up" => "&mode=stream-up",
            "stream-one" => "&mode=stream-one",
            "auto" => "&mode=auto",
            _ => {
                // IP entry / IP front value is never a CDN front.
                let front = std::env::var("VIREON_FRONT_DOMAIN")
                    .map(|v| { let v = v.trim();
                        !v.is_empty() && v.parse::<std::net::IpAddr>().is_err() })
                    .unwrap_or(false)
                    && ctx.host.parse::<std::net::IpAddr>().is_err();
                match xhttp_link_mode(front, crate::inbounds::front_port()) {
                    "packet-up" => "&mode=packet-up",
                    _ => "&mode=auto",
                }
            }
        }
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
        "vless" => format!("vless://{credential}@{h}:{p}?encryption=none&security={security}&type={transport}{mode_q}{grpc_q}{xudp_q}{sni_q}{reality_q}{fp_q}{alpn_q}{host_q}{path_q}#{name}"),
        "vmess" => {
            let cfg = json!({"v":"2","ps":ctx.name,"add":h,"port":p.to_string(),"id":credential,
                // aid=0 selects VMess AEAD; scy must be explicit:
                // "auto" is resolved differently per client (some
                // pick none/chacha) and sing-box AEAD inbound then
                // rejects the header ("bad request"). aes-128-gcm is
                // supported by sing-box, Xray and v2rayNG alike
                // (verified locally sing-box<->sing-box and
                // Xray-client -> sing-box, ws transport).
                "aid":"0","scy":"aes-128-gcm","net":transport,"type":"none","host":if h.parse::<std::net::IpAddr>().is_ok() && !ctx.sni.is_empty() { ctx.sni } else { h },
                // grpc: path IS the serviceName, no leading slash
                // (core service_name has none; a slash makes some
                // clients POST a different method path and 404).
                "path": if transport == "grpc" {
                    ctx.path.trim_start_matches('/')
                } else { ctx.path },
                "tls": if security == "tls" { "tls" } else { "" },
                "sni": if security == "tls" { if ctx.sni.is_empty() { h } else { ctx.sni } } else { "" },
                "fp": if security == "tls" { "chrome" } else { "" },
                "alpn": if security != "tls" { "" }
                    else if matches!(transport, "grpc" | "xhttp") { "h2" }
                    else if matches!(transport, "ws" | "httpupgrade") { "http/1.1" }
                    else { "" }});
            format!("vmess://{}", B64.encode(cfg.to_string()))
        }
        "trojan" => format!("trojan://{}@{h}:{p}?security={security}&type={transport}{mode_q}{grpc_q}{sni_q}{reality_q}{fp_q}{alpn_q}{host_q}{path_q}#{name}", urlencode(credential)),
        "shadowsocks" => {
            let method = extra.get("method").and_then(|v| v.as_str()).unwrap_or(SS_METHOD);
            let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{credential}"));
            if transport == "ws" {
                // Respect the DB inbound host/port/path: the plugin
                // dials h:p and upgrades path with Host=<sni|host>.
                // SIP003 option values escape ; = and backslash.
                let esc = |v: &str| v.replace('\\', "\\\\").replace(';', "\\;").replace('=', "\\=");
                // Plugin host is both the WS Host header and (with
                // tls) the SNI. When dialling a domain it must be
                // that domain: nginx routes/rejects by SNI+Host,
                // so a differing stored sni broke SS-WS while the
                // TCP port still answered. Only an IP dial host
                // uses the SNI domain (cert name) instead.
                let ws_host = if h.parse::<std::net::IpAddr>().is_ok()
                    && !ctx.sni.is_empty() { ctx.sni } else { h };
                let ws_path = if ctx.path.is_empty() { "/" } else { ctx.path };
                let mut plugin = format!("v2ray-plugin;mode=websocket;host={};path={};mux=0",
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
            // No IPv6 on the WG subnet (10.66.0.0/16): ::/0 would
            // black-hole client IPv6. DNS must ride the link or
            // several clients keep the carrier resolver (leak/block).
            format!("wireguard://{}@{h}:{p}?publickey={}&address={}&allowedips={}&dns={}&mtu={}&keepalive={}#{name}",
                urlencode(credential), urlencode(ctx.wg_server_public), urlencode(address),
                urlencode("0.0.0.0/0"),
                urlencode(if ctx.dns.is_empty() { "1.1.1.1" } else { ctx.dns }),
                if ctx.mtu > 0 { ctx.mtu } else { 1280 },
                if ctx.keepalive > 0 { ctx.keepalive } else { 25 })
        }
        "sudoku" => sudoku_link(credential, h, p, ctx.name, "legacy", true)?,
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
        format!("# AZARAKHSH WG-over-WebSocket enabled: wstunnel client -L udp://127.0.0.1:{}:{}:{} wss://{}/{} \n# then set Endpoint = 127.0.0.1:{} below.\n",
            ctx.port, ctx.host, ctx.port, ctx.host,
            if ctx.path.is_empty() { "wg-ws" } else { ctx.path.trim_start_matches('/') }, ctx.port)
    } else { String::new() };
    format!("{ws_note}[Interface]\nPrivateKey = {credential}\nAddress = {address}\nDNS = {}\nMTU = {}\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n",
        if ctx.dns.is_empty() { "1.1.1.1" } else { ctx.dns },
        if ctx.mtu > 0 { ctx.mtu } else { 1280 },
        ctx.wg_server_public, ctx.host, ctx.port,
        if ctx.keepalive > 0 { ctx.keepalive } else { 25 })
}

/// AmneziaWG obfuscation parameters (AWG 1.x set: junk packets,
/// handshake padding, magic headers). Derived deterministically from
/// the server public key so client links, the .conf download and the
/// amneziawg-go server config always agree without extra stored
/// state, and every deployment gets its own values (a static reused
/// set is itself a fingerprint). S1/S2 and H1-H4 must match on both
/// ends byte-for-byte or the handshake silently never completes.
#[derive(Debug, Clone, PartialEq)]
pub struct AwgParams {
    pub jc: i64, pub jmin: i64, pub jmax: i64,
    pub s1: i64, pub s2: i64,
    pub h1: u32, pub h2: u32, pub h3: u32, pub h4: u32,
}

pub fn awg_params(server_public_key: &str) -> AwgParams {
    let hex = crate::sha256_hex(format!("vireon-awg:{server_public_key}").as_bytes());
    let b = |i: usize| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0) as i64;
    let jc = 4 + b(0) % 9;              // 4..=12 junk packets
    let jmin = 40 + b(1) % 40;          // 40..=79
    let jmax = jmin + 40 + b(2) % 80;   // jmin+40 ..= jmin+119 (< path MTU)
    let s1 = 15 + b(3) % 100;           // 15..=114 handshake-init padding
    let mut s2 = 15 + b(4) % 100;
    if s1 + 56 == s2 { s2 += 1; }       // init/response must differ in size
    // Magic headers: large, distinct, non-overlapping, never 1..=4
    // (plain WireGuard message types).
    let h = |i: usize| {
        let v = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).unwrap_or(0);
        100_000 + v % 2_000_000_000
    };
    let (h1, mut h2, mut h3, mut h4) = (h(1), h(2), h(3), h(4));
    // Guarantee distinctness: the old fixed bumps could land ON
    // another header (e.g. h3 == h1, h3 += 2 == h2), producing a
    // duplicate magic header the proxy/sidecar reject. Bump until
    // distinct instead; values that never collided are unchanged,
    // so existing deployments keep their exact params. The range
    // cap (100_000 + 2_000_000_000) leaves headroom, no wrap.
    while h2 == h1 { h2 += 1; }
    while h3 == h1 || h3 == h2 { h3 += 1; }
    while h4 == h1 || h4 == h2 || h4 == h3 { h4 += 1; }
    debug_assert!(h1 != h2 && h1 != h3 && h1 != h4
        && h2 != h3 && h2 != h4 && h3 != h4);
    AwgParams { jc, jmin, jmax, s1, s2, h1, h2, h3, h4 }
}

impl AwgParams {
    /// [Interface] lines for an AmneziaWG .conf (client or server).
    pub fn conf_lines(&self) -> String {
        format!("Jc = {}\nJmin = {}\nJmax = {}\nS1 = {}\nS2 = {}\nH1 = {}\nH2 = {}\nH3 = {}\nH4 = {}\n",
            self.jc, self.jmin, self.jmax, self.s1, self.s2,
            self.h1, self.h2, self.h3, self.h4)
    }
    /// Query params for an amneziawg:// share link (ZedSecure /
    /// AmneziaWG-capable clients parse these).
    pub fn link_query(&self) -> String {
        format!("&jc={}&jmin={}&jmax={}&s1={}&s2={}&h1={}&h2={}&h3={}&h4={}",
            self.jc, self.jmin, self.jmax, self.s1, self.s2,
            self.h1, self.h2, self.h3, self.h4)
    }
}

/// AmneziaWG share link: same keypair/address as plain WireGuard,
/// endpoint on the AWG UDP port, obfuscation params in the query.
/// MTU 1280 + keepalive 25 are the Iran-safe defaults (mobile NAT +
/// PPPoE paths); ctx values win when the admin set them.
pub fn amneziawg_link(credential: &str, extra: &Value, ctx: &LinkCtx) -> String {
    let address = extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32");
    let awg = awg_params(ctx.wg_server_public);
    format!("amneziawg://{}@{}:{}?publickey={}&address={}&allowedips={}&dns={}&mtu={}&keepalive={}{}#{}",
        urlencode(credential), ctx.host, ctx.port,
        urlencode(ctx.wg_server_public), urlencode(address),
        urlencode("0.0.0.0/0"),
        urlencode(if ctx.dns.is_empty() { "1.1.1.1" } else { ctx.dns }),
        if ctx.mtu > 0 { ctx.mtu } else { 1280 },
        if ctx.keepalive > 0 { ctx.keepalive } else { 25 },
        awg.link_query(), urlencode(ctx.name))
}

/// AmneziaWG client .conf (official AmneziaWG app / ZedSecure import).
pub fn amneziawg_client_config(credential: &str, extra: &Value, ctx: &LinkCtx) -> String {
    let address = extra.get("address").and_then(|v| v.as_str()).unwrap_or("10.66.0.2/32");
    let awg = awg_params(ctx.wg_server_public);
    format!("[Interface]\nPrivateKey = {credential}\nAddress = {address}\nDNS = {}\nMTU = {}\n{}\n[Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n",
        if ctx.dns.is_empty() { "1.1.1.1" } else { ctx.dns },
        if ctx.mtu > 0 { ctx.mtu } else { 1280 },
        awg.conf_lines(), ctx.wg_server_public, ctx.host, ctx.port,
        if ctx.keepalive > 0 { ctx.keepalive } else { 25 })
}

/// One validated WireGuard peer (username, public_key, address/32).
pub type WgPeer = (String, String, String);

fn valid_wg_key(key: &str) -> bool {
    B64.decode(key.trim()).map(|b| b.len() == 32).unwrap_or(false)
}

/// Validate the peer list shared by the sing-box WG endpoint and the
/// AmneziaWG server conf. A corrupt/missing extra_json must fail
/// loudly: silently emitting an empty public_key or the fallback
/// 10.66.0.2/32 address produced duplicate-IP peers and a core that
/// either refused the config or routed one user to another. Duplicate
/// peer IPs / public keys are rejected for the same reason.
pub fn wg_peers(users: &[ServerUser]) -> Result<Vec<WgPeer>, String> {
    let mut peers = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();
    let mut seen_ips = std::collections::HashSet::new();
    for u in users {
        if !u.extra.is_object() {
            return Err(format!(
                "wireguard peer {}: extra_json is not an object (corrupt?)",
                u.username));
        }
        let pubkey = u.extra.get("public_key").and_then(|v| v.as_str())
            .unwrap_or("").trim();
        if !valid_wg_key(pubkey) {
            return Err(format!(
                "wireguard peer {}: missing/invalid public_key in extra_json",
                u.username));
        }
        let addr = u.extra.get("address").and_then(|v| v.as_str())
            .unwrap_or("").trim();
        let ip_str = addr.strip_suffix("/32").ok_or_else(|| format!(
            "wireguard peer {}: address {addr:?} is not an IPv4 /32", u.username))?;
        let ip: std::net::Ipv4Addr = ip_str.parse().map_err(|_| format!(
            "wireguard peer {}: address {addr:?} is not a valid IPv4 /32",
            u.username))?;
        let o = ip.octets();
        if o[0] != 10 || o[1] != 66 || ip == std::net::Ipv4Addr::new(10, 66, 0, 0)
            || ip == std::net::Ipv4Addr::new(10, 66, 0, 1)
            || ip == std::net::Ipv4Addr::new(10, 66, 255, 255) {
            return Err(format!(
                "wireguard peer {}: address {addr} outside usable 10.66.0.0/16 peer range",
                u.username));
        }
        if !seen_keys.insert(pubkey.to_string()) {
            return Err(format!(
                "wireguard peer {}: duplicate public_key", u.username));
        }
        if !seen_ips.insert(ip) {
            return Err(format!(
                "wireguard peer {}: duplicate peer IP {ip}", u.username));
        }
        peers.push((u.username.clone(), pubkey.to_string(), format!("{ip}/32")));
    }
    Ok(peers)
}

/// sing-box WireGuard endpoint object (top-level `endpoints[]`, not an
/// inbound). Shared by core_config and the server-config API so the
/// panel, the sync script and the host core always agree on peers.
pub fn wireguard_endpoint(port: i64, users: &[ServerUser],
    wg_server_private: &str, mtu: i64) -> Result<Value, String>
{
    if !(1..=65535).contains(&port) { return Err("invalid port".into()); }
    if !valid_wg_key(wg_server_private) {
        return Err("wireguard server private_key missing/invalid".into());
    }
    let peers = wg_peers(users)?;
    Ok(json!({"type": "wireguard", "tag": "wireguard-in",
        "listen_port": port, "address": ["10.66.0.1/16"],
        "private_key": wg_server_private,
        "mtu": if mtu > 0 { mtu } else { 1280 },
        "peers": peers.iter().map(|(_, pubkey, addr)| json!({
            "public_key": pubkey, "allowed_ips": [addr],
        })).collect::<Vec<_>>() }))
}

/// amneziawg-go server .conf: same server keypair and peer list as
/// plain WireGuard (10.66.0.1/16), obfuscation params matching the
/// client links. Served only on the admin-only server-config API
/// (it carries the server private key, like mtg's toml secret).
pub fn amneziawg_server_config(port: i64, wg_port: i64, users: &[ServerUser],
    wg_server_private: &str, wg_server_public: &str, mtu: i64)
    -> Result<String, String>
{
    if !(1..=65535).contains(&port) || !(1..=65535).contains(&wg_port) {
        return Err("invalid port".into());
    }
    if port == wg_port {
        return Err(format!(
            "amneziawg port {port} collides with plain wireguard port; \
             set a distinct awg_port"));
    }
    if !valid_wg_key(wg_server_private) || !valid_wg_key(wg_server_public) {
        return Err("wireguard server keypair missing/invalid".into());
    }
    let peers = wg_peers(users)?;
    let awg = awg_params(wg_server_public);
    // The upstream-port comment lets the userspace AWG proxy
    // (scripts/awg_proxy.py, for hosts without /dev/net/tun) relay
    // de-obfuscated packets to the plain sing-box WG endpoint.
    // awg setconf ignores comments, so the TUN route is unaffected.
    let mut out = format!("[Interface]\nPrivateKey = {wg_server_private}\nAddress = 10.66.0.1/16\nListenPort = {port}\n# VireonWGUpstreamPort = {wg_port}\nMTU = {}\n{}",
        if mtu > 0 { mtu } else { 1280 }, awg.conf_lines());
    for (username, pubkey, addr) in &peers {
        out.push_str(&format!("\n[Peer]\n# {username}\nPublicKey = {pubkey}\nAllowedIPs = {addr}\n"));
    }
    Ok(out)
}

/// Single source of truth for the MTProto FakeTLS SNI: telemt
/// always runs tls=true with tls_domain = effective SNI (default
/// dl.google.com), so links must NEVER carry the plain secret form
/// when the configured SNI is empty — Telegram would silently fail
/// against the FakeTLS core while TCP still connects ("ping, no
/// data"). Every link/config/diagnostic path goes through here.
pub fn effective_mtproto_sni(sni: &str) -> &str {
    if sni.trim().is_empty() { crate::sponsor::DEFAULT_SPONSOR_SNI }
    else { sni.trim() }
}

/// Full MTProto secret for links: always FakeTLS
/// `ee<32hex><hex(effective sni)>`.
pub fn mtproto_full_secret(secret: &str, sni: &str) -> String {
    let sni = effective_mtproto_sni(sni);
    format!("ee{secret}{}", sni.bytes().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Legacy helper kept for callers/tests: telemt config for a single
/// shared secret + optional sponsor adtag. mtg v2 removed adtag
/// support, so the MTProto core is telemt (middle-proxy mode); the
/// full multi-channel config is built in sponsor::server_config.
pub fn mtg_config_toml(port: i64, full_secret: &str, adtag: &str) -> String {
    // full_secret may be ee<32hex><hex(sni)>; telemt users carry the
    // bare 32-hex secret and the SNI separately in [censorship].
    let (secret, sni) = parse_mtproto_full_secret(full_secret);
    let channels = if settings::valid_adtag(adtag) {
        vec![crate::sponsor::Channel { id: 0, name: String::new(),
            username: String::new(), secret: secret.clone(),
            adtag: adtag.to_string(), enabled: true, apply_to_all: true }]
    } else { Vec::new() };
    crate::sponsor::telemt_config_toml(port, &secret, &sni, "", &channels, true)
}

/// Split ee<32hex><hex(sni)> (or bare 32hex) into (secret, sni).
pub fn parse_mtproto_full_secret(full: &str) -> (String, String) {
    let f = full.trim().to_ascii_lowercase();
    if let Some(rest) = f.strip_prefix("ee") {
        if rest.len() >= 32 && rest[..32].chars().all(|c| c.is_ascii_hexdigit()) {
            let sni = hex::decode(&rest[32..]).ok()
                .and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
            return (rest[..32].to_string(), sni);
        }
    }
    (f, String::new())
}


// ---------- Sudoku (independent SUDOKU-ASCII/sudoku sidecar) ----------
// NOT sing-box and NOT Xray's incompatible "sudoku" finalmask: the
// official GPL-3.0 sudoku binary runs as a separate sidecar
// (scripts/install_sudoku.sh + scripts/sync_sudoku.py). Key model
// (official -keygen): a master scalar x (edwards25519), master public
// key x*B in the server config, and per-user "split" private keys
// (r, k) with r + k = x (mod L) in client configs. Honest caveat: a
// split-key holder can recompute x = r + k, so per-user revocation
// relies on the server `users` whitelist (user hash
// sha256(private_key_bytes)[:8]) that the generated server config
// always carries — never emit a config without it. The master
// private/public keys themselves are never put in a subscription.

pub const SUDOKU_HTTPMASK_MODES: [&str; 6] =
    ["legacy", "stream", "poll", "ws", "auto", "off"];
pub fn valid_sudoku_httpmask_mode(v: &str) -> bool {
    SUDOKU_HTTPMASK_MODES.contains(&v)
}
pub fn valid_sudoku_split_key(v: &str) -> bool {
    v.len() == 128 && v.chars().all(|c| c.is_ascii_hexdigit())
}
pub fn valid_sudoku_public_key(v: &str) -> bool {
    v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())
}

fn sudoku_scalar_from_wide(bytes: &[u8]) -> curve25519_dalek::scalar::Scalar {
    let mut wide = [0u8; 64];
    wide[..bytes.len().min(64)].copy_from_slice(&bytes[..bytes.len().min(64)]);
    curve25519_dalek::scalar::Scalar::from_bytes_mod_order_wide(&wide)
}
fn sudoku_master_scalar(master_private_hex: &str)
    -> Result<curve25519_dalek::scalar::Scalar, String>
{
    let bytes = hex::decode(master_private_hex.trim())
        .map_err(|_| "sudoku master private key is not hex".to_string())?;
    if bytes.len() != 32 {
        return Err("sudoku master private key must be 32 bytes hex".into());
    }
    // Go filippo.io/edwards25519 Scalar.SetUniformBytes reduces mod L;
    // from_bytes_mod_order does the same for a 32-byte input.
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(curve25519_dalek::scalar::Scalar::from_bytes_mod_order(arr))
}
/// Master public key (compressed edwards25519 point, hex) for a
/// master private scalar — matches official `-keygen` output.
pub fn sudoku_master_public(master_private_hex: &str) -> Result<String, String> {
    let x = sudoku_master_scalar(master_private_hex)?;
    let point = curve25519_dalek::constants::ED25519_BASEPOINT_POINT * x;
    Ok(hex::encode(point.compress().as_bytes()))
}
/// Generate a fresh master keypair: (private_hex, public_hex).
pub fn sudoku_generate_master() -> (String, String) {
    let x = sudoku_scalar_from_wide(&crate::random_bytes(64));
    let private = hex::encode(x.as_bytes());
    let public = sudoku_master_public(&private).unwrap_or_default();
    (private, public)
}
/// Derive a fresh per-user split private key (128 hex) from the
/// master private key: r random, k = x - r (mod L).
pub fn sudoku_derive_split_key(master_private_hex: &str) -> Result<String, String> {
    let x = sudoku_master_scalar(master_private_hex)?;
    let r = sudoku_scalar_from_wide(&crate::random_bytes(64));
    let k = x - r;
    Ok(format!("{}{}", hex::encode(r.as_bytes()), hex::encode(k.as_bytes())))
}
/// Whitelist identity the client sends in the handshake:
/// hex(sha256(split_key_bytes)[:8]) — 16 hex chars.
pub fn sudoku_user_hash(split_key_hex: &str) -> Result<String, String> {
    if !valid_sudoku_split_key(split_key_hex) {
        return Err("sudoku split key must be 128 hex chars".into());
    }
    let bytes = hex::decode(split_key_hex).map_err(|e| e.to_string())?;
    Ok(crate::sha256_hex(&bytes)[..16].to_string())
}

/// Official sudoku:// short link: base64url(no pad) of the JSON
/// payload {n,h,p,k,a,e,m,hm?,hd?,x?} (internal/config/shortlink.go
/// in SUDOKU-ASCII/sudoku). Padding is fixed 5/15 by the link
/// parser, so the server config uses exactly that. `hm` is omitted
/// for the legacy default, `hd` set when the mask is off, and
/// `x:true` selects the packed (bandwidth-optimized) downlink —
/// without it the client assumes pure downlink and will not match
/// a packed server (enable_pure_downlink=false).
pub fn sudoku_link(split_key: &str, host: &str, port: i64, name: &str,
                   httpmask_mode: &str, packed_downlink: bool)
    -> Result<String, String> {
    if !valid_sudoku_split_key(split_key) {
        return Err("sudoku credential missing/not derived yet".into());
    }
    if !valid_sudoku_httpmask_mode(httpmask_mode) {
        return Err(format!("invalid sudoku httpmask mode {httpmask_mode}"));
    }
    if host.is_empty() || !(1..=65535).contains(&port) {
        return Err("sudoku host/port invalid".into());
    }
    let mut payload = serde_json::Map::new();
    if !name.trim().is_empty() {
        payload.insert("n".into(), json!(name));
    }
    payload.insert("h".into(), json!(host));
    payload.insert("p".into(), json!(port));
    payload.insert("k".into(), json!(split_key.to_ascii_lowercase()));
    payload.insert("a".into(), json!("entropy"));
    payload.insert("e".into(), json!("chacha20-poly1305"));
    payload.insert("m".into(), json!(1080));
    if httpmask_mode == "off" {
        payload.insert("hd".into(), json!(true));
    } else if httpmask_mode != "legacy" {
        payload.insert("hm".into(), json!(httpmask_mode));
    }
    if packed_downlink {
        payload.insert("x".into(), json!(true));
    }
    Ok(format!("sudoku://{}",
        URL_SAFE_NO_PAD.encode(Value::Object(payload).to_string())))
}

/// Official server config JSON for the sudoku sidecar. `users` is
/// the whitelist (alias + user hash, never a private key); an empty
/// list is emitted as-is and sync_sudoku.py treats it as "stop the
/// sidecar" rather than risking an open server. The external
/// controller (loopback only) feeds agent stats polling (/users).
pub fn sudoku_server_config(port: i64, master_public: &str,
                            httpmask_mode: &str, users: &[ServerUser],
                            controller_secret: &str, packed_downlink: bool)
    -> Result<Value, String>
{
    if !(1..=65535).contains(&port) { return Err("invalid port".into()); }
    if !valid_sudoku_public_key(master_public) {
        return Err("sudoku master public key missing/invalid".into());
    }
    if !valid_sudoku_httpmask_mode(httpmask_mode) {
        return Err(format!("invalid sudoku httpmask mode {httpmask_mode}"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut whitelist = Vec::new();
    for u in users {
        let hash = sudoku_user_hash(&u.credential).map_err(|e| format!(
            "sudoku user {}: {e}", u.username))?;
        if !seen.insert(hash.clone()) {
            return Err(format!("sudoku duplicate user hash for {}", u.username));
        }
        whitelist.push(json!({"alias": u.username, "key": hash}));
    }
    Ok(json!({
        "mode": "server",
        "transport": "tcp",
        "local_port": port,
        "fallback_address": "127.0.0.1:80",
        "key": master_public.to_ascii_lowercase(),
        "aead": "chacha20-poly1305",
        "suspicious_action": "fallback",
        "padding_min": 5,
        "padding_max": 15,
        "ascii": "prefer_entropy",
        // Packed downlink (~1.33x wire) vs pure (~4x): the single
        // biggest download-speed lever Sudoku offers; uplink stays
        // pure Sudoku either way (inherent ~4x, see PROTOCOLS.md).
        "enable_pure_downlink": !packed_downlink,
        "multiplex": "off",
        "httpmask": {
            "disable": httpmask_mode == "off",
            "mode": if httpmask_mode == "off" { "legacy" } else { httpmask_mode },
            "tls": false, "host": "", "path_root": "",
        },
        "users": whitelist,
        "external_controller": "127.0.0.1:19090",
        "secret": controller_secret,
    }))
}

/// Ensure the panel Sudoku master keypair + controller secret exist
/// (generated once, private parts encrypted at rest). Returns
/// (master_private, master_public, controller_secret). Admin-only
/// callers only: the private key must never reach a subscription.
pub async fn ensure_sudoku_master(pool: &sqlx::SqlitePool)
    -> Result<(String, String, String), String>
{
    let stored = settings::get(pool, "proto_sudoku_master_private").await;
    let (private, public) = if stored.is_empty() {
        let (private, public) = sudoku_generate_master();
        let enc = secrets::encrypt_secret(&private)?;
        settings::set(pool, "proto_sudoku_master_private", &enc).await
            .map_err(|e| e.to_string())?;
        settings::set(pool, "proto_sudoku_master_public", &public).await
            .map_err(|e| e.to_string())?;
        (private, public)
    } else {
        let private = secrets::decrypt_secret(&stored)
            .map_err(|e| format!("sudoku master private key: {e}"))?;
        let public = sudoku_master_public(&private)?;
        // Keep the public copy in step (also repairs a lost row).
        if settings::get(pool, "proto_sudoku_master_public").await != public {
            settings::set(pool, "proto_sudoku_master_public", &public).await
                .map_err(|e| e.to_string())?;
        }
        (private, public)
    };
    let stored_secret = settings::get(pool, "proto_sudoku_controller_secret").await;
    let controller_secret = if stored_secret.is_empty() {
        let secret = crate::random_hex(24);
        let enc = secrets::encrypt_secret(&secret)?;
        settings::set(pool, "proto_sudoku_controller_secret", &enc).await
            .map_err(|e| e.to_string())?;
        secret
    } else {
        secrets::decrypt_secret(&stored_secret)
            .map_err(|e| format!("sudoku controller secret: {e}"))?
    };
    Ok((private, public, controller_secret))
}

/// Derive + store a user's Sudoku split key when their sudoku row
/// is enabled and has no valid key yet. Idempotent; existing valid
/// keys are kept (rotating would break imported configs).
pub async fn ensure_sudoku_user_credential(pool: &sqlx::SqlitePool, user_id: i64)
    -> Result<bool, String>
{
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT credential,enabled FROM user_protocols \
         WHERE user_id=? AND protocol='sudoku'")
        .bind(user_id).fetch_optional(pool).await
        .map_err(|e| e.to_string())?;
    let Some((stored, enabled)) = row else { return Ok(false) };
    if enabled == 0 { return Ok(false); }
    let current = secrets::decrypt_secret(&stored).unwrap_or_default();
    if valid_sudoku_split_key(&current) { return Ok(false); }
    let (master_private, _, _) = ensure_sudoku_master(pool).await?;
    let split = sudoku_derive_split_key(&master_private)?;
    let enc = secrets::encrypt_secret(&split)?;
    sqlx::query("UPDATE user_protocols SET credential=? \
                 WHERE user_id=? AND protocol='sudoku'")
        .bind(enc).bind(user_id).execute(pool).await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Backfill Hysteria2 rows for existing users when the protocol
/// is enabled (Sudoku ensure-on-enable pattern): INSERT OR IGNORE
/// with a fresh credential and enabled=0 (admin opts each user
/// in), never overwriting an existing row/credential. A legacy
/// row with an empty credential gets one filled (nothing real is
/// overwritten). Returns rows created/filled.
pub async fn ensure_hysteria2_backfill(pool: &sqlx::SqlitePool)
    -> Result<u64, String>
{
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM users")
        .fetch_all(pool).await.map_err(|e| e.to_string())?;
    let mut changed = 0u64;
    for uid in ids {
        let enc = secrets::encrypt_secret(&crate::random_hex(16))?;
        let r = sqlx::query(
            "INSERT OR IGNORE INTO user_protocols \
             (user_id,protocol,credential,extra_json,enabled) \
             VALUES(?,'hysteria2',?,'{}',0)")
            .bind(uid).bind(&enc).execute(pool).await
            .map_err(|e| e.to_string())?;
        changed += r.rows_affected();
        if r.rows_affected() == 0 {
            let r = sqlx::query(
                "UPDATE user_protocols SET credential=? \
                 WHERE user_id=? AND protocol='hysteria2' \
                   AND (credential='' OR credential IS NULL)")
                .bind(&enc).bind(uid).execute(pool).await
                .map_err(|e| e.to_string())?;
            changed += r.rows_affected();
        }
    }
    Ok(changed)
}

/// Hysteria2 is a UDP listener: it collides only with the other
/// UDP listeners (plain WireGuard, AmneziaWG). An equal TCP port
/// (e.g. MTProto on the same allocation number) is fine. Pure.
pub fn hysteria2_udp_collision(hy2_port: i64, wg_enabled: bool,
    wg_port: i64, awg_enabled: bool, awg_port: i64) -> Option<String>
{
    if wg_enabled && hy2_port == wg_port {
        return Some(format!(
            "hysteria2 UDP port {hy2_port} collides with the \
             wireguard UDP port; set a distinct hysteria2 port"));
    }
    if wg_enabled && awg_enabled && hy2_port == awg_port {
        return Some(format!(
            "hysteria2 UDP port {hy2_port} collides with the \
             amneziawg UDP port (awg_port); set a distinct \
             hysteria2 port"));
    }
    None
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
            // Cert/key paths are settings (deploy sets persistent
            // paths); generic /etc/vireon defaults otherwise.
            let (cert, key) = match ps {
                Some(ps) => settings::hysteria2_cert_paths(ps),
                None => ("/etc/vireon/cert.pem".into(),
                         "/etc/vireon/key.pem".into()),
            };
            let mut tls = json!({"enabled": true, "alpn": ["h3"],
                "certificate_path": cert, "key_path": key});
            if let Some(ps) = ps {
                if !ps.sni.trim().is_empty() {
                    tls["server_name"] = json!(ps.sni.trim());
                }
            }
            c["tls"] = tls;
            c }
        "wireguard" => wireguard_endpoint(port, users, wg_server_private,
            ps.map(|p| p.mtu).unwrap_or(1280))?,
        "mtproto" => {
            // telemt serves secret GROUPS (default + sponsor channels);
            // the full multi-channel config comes from sponsor.rs in
            // get_server_config. This arm is the legacy single-group shape.
            let (secret, adtag, sponsor) = match ps {
                Some(ps) => (ps.mtproto_secret.clone(), ps.adtag.clone(), ps.sponsor_channel.clone()),
                None => (String::new(), String::new(), String::new()),
            };
            let sni = ps.map(|p| p.sni.clone()).unwrap_or_default();
            let full = mtproto_full_secret(&secret, &sni);
            json!({"type": "mtproto", "tag": "mtproto-in", "listen": "::", "listen_port": port,
                "engine": "telemt", "secret": full, "sni": sni,
                "adtag": adtag, "sponsor_channel": sponsor,
                "sponsor_active": settings::valid_adtag(&adtag),
                "telemt_config_toml": mtg_config_toml(port, &full, &adtag),
                "mtg_config_toml": mtg_config_toml(port, &full, &adtag) })
        }
        "sudoku" => {
            // Official sidecar config; master public + httpmask mode
            // come from protocol settings, controller secret is
            // injected by get_server_config (admin-only) afterwards.
            let (public, mode, packed) = match ps {
                Some(ps) => (ps.sudoku_master_public.clone(),
                             ps.sudoku_httpmask_mode.clone(),
                             ps.sudoku_packed_downlink),
                None => (String::new(), "legacy".to_string(), true),
            };
            sudoku_server_config(port, &public, &mode, users, "", packed)?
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
                    "httpupgrade" => {
                        // Empty host = accept the forwarded Host.
                        // A stale stored host (previous domain)
                        // makes sing-box reject the upgrade nginx
                        // forwards with the current front Host.
                        let mut t = json!({"type": "httpupgrade",
                            "path": if ps.path.is_empty() { "/".to_string() } else { ps.path.clone() }});
                        if !ps.host.trim().is_empty() {
                            t["host"] = json!(ps.host.trim());
                        }
                        cfg["transport"] = t;
                    }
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
        "sudoku" => "sudoku://",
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
        "sudoku" => {
            let raw = URL_SAFE_NO_PAD.decode(rest.trim())
                .map_err(|_| "sudoku payload not base64url")?;
            let v: Value = serde_json::from_slice(&raw)
                .map_err(|_| "sudoku payload not json")?;
            if v.get("h").and_then(|x| x.as_str()).unwrap_or("").is_empty() {
                return Err("sudoku link missing host".into());
            }
            let port = v.get("p").and_then(|x| x.as_i64()).unwrap_or(0);
            if !(1..=65535).contains(&port) {
                return Err("sudoku link port out of range".into());
            }
            if !valid_sudoku_split_key(v.get("k").and_then(|x| x.as_str()).unwrap_or("")) {
                return Err("sudoku link key must be a 128-hex split key".into());
            }
            if let Some(hm) = v.get("hm").and_then(|x| x.as_str()) {
                if !valid_sudoku_httpmask_mode(hm) || hm == "off" {
                    return Err("sudoku link httpmask mode invalid".into());
                }
            }
        }
        "mtproto" => {
            if !rest.contains("server=") || !rest.contains("port=") || !rest.contains("secret=") {
                return Err("mtproto link missing params".into());
            }
        }
        "wireguard" => {
            for k in ["publickey=", "address=", "allowedips=", "dns="] {
                if !rest.contains(k) { return Err(format!("wireguard link missing {k}")); }
            }
            // No IPv6 on the WG subnet: ::/0 black-holes client IPv6.
            if rest.contains("%3A%3A%2F0") || rest.contains("::/0") {
                return Err("wireguard allowedips must not contain ::/0 (no IPv6)".into());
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
    if protocol == "sudoku" {
        // Official sidecar shape (no sing-box type/listen_port).
        if cfg.get("mode").and_then(|v| v.as_str()) != Some("server") {
            return Err("sudoku mode must be server".into());
        }
        let port = cfg.get("local_port").and_then(|v| v.as_i64())
            .ok_or("sudoku missing local_port")?;
        if !(1..=65535).contains(&port) { return Err("port out of range".into()); }
        if !valid_sudoku_public_key(cfg.get("key").and_then(|v| v.as_str()).unwrap_or("")) {
            return Err("sudoku key must be the 64-hex master public key".into());
        }
        let users = cfg.get("users").and_then(|v| v.as_array())
            .ok_or("sudoku users whitelist missing (open server refused)")?;
        let mut seen = std::collections::HashSet::new();
        for u in users {
            let key = u.get("key").and_then(|v| v.as_str()).unwrap_or("");
            // Whitelist entries carry the 16-hex user hash only; a
            // 128-hex private key here would leak client credentials
            // into the server config file.
            if key.len() != 16 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("sudoku whitelist key must be a 16-hex user hash".into());
            }
            if !seen.insert(key.to_string()) {
                return Err("sudoku duplicate whitelist hash".into());
            }
        }
        let mode = cfg.pointer("/httpmask/mode").and_then(|v| v.as_str()).unwrap_or("");
        if !valid_sudoku_httpmask_mode(mode) || mode == "off" {
            return Err("sudoku httpmask.mode invalid".into());
        }
        if cfg.get("padding_min").and_then(|v| v.as_i64()) != Some(5)
            || cfg.get("padding_max").and_then(|v| v.as_i64()) != Some(15) {
            return Err("sudoku padding must be 5/15 (short-link parser fixes it)".into());
        }
        return Ok(());
    }
    let ty = cfg.get("type").and_then(|v| v.as_str()).ok_or("missing type")?;
    let expected = if protocol == "shadowsocks" { "shadowsocks" } else { protocol };
    if ty != expected { return Err(format!("type mismatch: {ty} != {expected}")); }
    let port = cfg.get("listen_port").and_then(|v| v.as_i64()).ok_or("missing listen_port")?;
    if !(1..=65535).contains(&port) { return Err("port out of range".into()); }
    if protocol == "mtproto" {
        // telemt: users are secret groups in [access.users].
        // Middle-proxy mode is required ONLY when an adtag is
        // present (sponsored channel); without one the panel emits
        // direct-DC mode for speed. Either way the mode line must
        // exist and must not contradict the tags.
        if cfg.get("engine").and_then(|v| v.as_str()) != Some("telemt") {
            return Err("mtproto engine must be telemt".into());
        }
        let toml = cfg.get("telemt_config_toml").and_then(|v| v.as_str())
            .unwrap_or("");
        let middle = toml.contains("use_middle_proxy = true");
        let direct = toml.contains("use_middle_proxy = false");
        let has_tag = toml.contains("ad_tag =")
            || toml.contains("[access.user_ad_tags]");
        if middle == direct || !toml.contains("[access.users]")
            || (has_tag && !middle) {
            return Err("mtproto telemt_config_toml mode/users inconsistent".into());
        }
        if cfg.get("users").is_some() {
            return Err("mtproto config must not carry per-user entries".into());
        }
        // Split direct instance, when present, must be direct-DC with
        // no ad tags (it exists to avoid the ME hop entirely).
        if let Some(direct) = cfg.get("telemt_direct_config_toml")
            .and_then(|v| v.as_str()) {
            if !direct.contains("use_middle_proxy = false")
                || direct.contains("ad_tag =")
                || direct.contains("[access.user_ad_tags]")
                || !direct.contains("[access.users]") {
                return Err("mtproto direct instance must be direct-DC                             with no ad tags".into());
            }
            if !middle {
                return Err("mtproto direct instance requires an active                             sponsor (middle) instance".into());
            }
        }
    } else if protocol == "hysteria2" {
        if !cfg.get("users").map(|v| v.is_array()).unwrap_or(false) {
            return Err("missing users array".into());
        }
        for u in cfg["users"].as_array().unwrap() {
            if u.get("password").and_then(|v| v.as_str())
                .unwrap_or("").is_empty() {
                return Err("hysteria2 user with empty password".into());
            }
        }
        let tls = cfg.get("tls").ok_or("hysteria2 missing tls")?;
        if tls.get("enabled").and_then(|v| v.as_bool()) != Some(true) {
            return Err("hysteria2 tls must be enabled".into());
        }
        for k in ["certificate_path", "key_path"] {
            if tls.get(k).and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                return Err(format!("hysteria2 tls {k} missing"));
            }
        }
        if let Some(obfs) = cfg.get("obfs") {
            if obfs.get("type").and_then(|v| v.as_str()) != Some("salamander")
                || obfs.get("password").and_then(|v| v.as_str())
                    .unwrap_or("").is_empty() {
                return Err("hysteria2 obfs must be salamander with password".into());
            }
        }
    } else if protocol == "wireguard" {
        let privkey = cfg.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
        if !valid_wg_key(privkey) {
            return Err("missing/invalid private_key".into());
        }
        let peers = cfg.get("peers").and_then(|v| v.as_array())
            .ok_or("missing peers")?;
        // Re-run the peer validation on the emitted shape: empty or
        // duplicate public keys / peer IPs must never reach a core.
        let users: Vec<ServerUser> = peers.iter().enumerate().map(|(i, peer)| {
            let addr = peer.get("allowed_ips").and_then(|v| v.as_array())
                .and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
            ServerUser { username: format!("peer{i}"), credential: String::new(),
                extra: json!({"public_key": peer.get("public_key")
                    .and_then(|v| v.as_str()).unwrap_or(""),
                    "address": addr}) }
        }).collect();
        wg_peers(&users)?;
    } else if !cfg.get("users").map(|v| v.is_array()).unwrap_or(false) {
        return Err("missing users array".into());
    }
    Ok(())
}

// ---------- safe command layer: fixed argv from an allowlist, never shell ----------
pub const SERVICE_ALLOWLIST: [&str; 5] = [
    "vireon-singbox", "vireon-hysteria2", "vireon-wireguard", "vireon-mtproto",
    "vireon-sudoku",
];
pub fn service_for(protocol: &str) -> Option<&'static str> {
    match protocol {
        "vless" | "vmess" | "trojan" | "shadowsocks" => Some("vireon-singbox"),
        "hysteria2" => Some("vireon-hysteria2"),
        "wireguard" => Some("vireon-wireguard"),
        "mtproto" => Some("vireon-mtproto"),
        "sudoku" => Some("vireon-sudoku"),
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
    let out = tokio::time::timeout(std::time::Duration::from_secs(15),
        tokio::process::Command::new(&argv[0]).args(&argv[1..]).output())
        .await.map_err(|_| "command timed out after 15s".to_string())?
        .map_err(|e| e.to_string())?;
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
    pub awg_enabled: Option<bool>,
    pub awg_port: Option<i64>,
    /// MTProto sponsor adtag (@MTProxybot); "" clears.
    pub adtag: Option<String>,
    /// MTProto sponsor channel display name/@username; "" clears.
    pub sponsor_channel: Option<String>,
    /// Sudoku httpmask mode: legacy|stream|poll|ws|auto|off.
    pub httpmask_mode: Option<String>,
    /// Sudoku verified gate (admin sets after a real phone test).
    pub sudoku_verified: Option<bool>,
    /// Sudoku packed downlink toggle (default on).
    pub sudoku_packed_downlink: Option<bool>,
    /// MTProto split: direct-instance FakeTLS SNI ("" = panel default
    /// distinct from sponsor SNI).
    pub mtproto_direct_sni: Option<String>,
    /// MTProto split: direct-instance loopback listen port.
    pub mtproto_direct_port: Option<i64>,
    /// MTProto sponsor instance middle_proxy_pool_size A/B (0 = omit).
    pub mtproto_middle_pool_size: Option<i64>,
    /// MTProto shared secret rotation (32 hex); omit = keep.
    pub mtproto_secret: Option<String>,
    /// Hysteria2 verified gate (admin sets after a real phone test).
    pub hysteria2_verified: Option<bool>,
    /// Hysteria2 core TLS cert/key paths; "" = generic defaults.
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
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
    let awg_enabled = nested.awg_enabled.or(body.flat.awg_enabled);
    let awg_port = nested.awg_port.or(body.flat.awg_port);
    let adtag = pick(nested.adtag, body.flat.adtag);
    let sponsor_channel = pick(nested.sponsor_channel, body.flat.sponsor_channel);
    let mtproto_direct_sni = pick(nested.mtproto_direct_sni, body.flat.mtproto_direct_sni);
    let mtproto_direct_port = nested.mtproto_direct_port.or(body.flat.mtproto_direct_port);
    let mtproto_middle_pool_size =
        nested.mtproto_middle_pool_size.or(body.flat.mtproto_middle_pool_size);
    let httpmask_mode = pick(nested.httpmask_mode, body.flat.httpmask_mode);
    let sudoku_verified = nested.sudoku_verified.or(body.flat.sudoku_verified);
    let sudoku_packed_downlink =
        nested.sudoku_packed_downlink.or(body.flat.sudoku_packed_downlink);
    let mtproto_secret = pick(nested.mtproto_secret, body.flat.mtproto_secret);
    let hysteria2_verified = nested.hysteria2_verified.or(body.flat.hysteria2_verified);
    let cert_path = pick(nested.cert_path, body.flat.cert_path);
    let key_path = pick(nested.key_path, body.flat.key_path);

    let sync = (enabled, port, transport.clone(), security.clone(), path.clone(), host.clone(), sni.clone());
    let pool = state.pool().await;
    // Allowlist per protocol, validated BEFORE persisting anything:
    // free-form values produced silently broken links (e.g.
    // transport=ws on hysteria2, security=banana). Hysteria2 is
    // UDP + TLS only.
    let allowed_transports: &[&str] = match protocol.as_str() {
        "vless" | "vmess" | "trojan" => &["tcp", "ws", "grpc", "httpupgrade", "xhttp"],
        "shadowsocks" => &["tcp", "ws"],
        "wireguard" | "hysteria2" => &["udp"],
        _ => &["tcp"],
    };
    let allowed_security: &[&str] = match protocol.as_str() {
        "vless" | "vmess" | "trojan" => &["none", "tls", "reality"],
        "shadowsocks" => &["none", "tls"],
        "hysteria2" => &["tls"],
        _ => &["none"],
    };
    for (key, value, allowed) in [("transport", &transport, allowed_transports),
                                  ("security", &security, allowed_security)] {
        if let Some(v) = value {
            let v = v.trim();
            if !v.is_empty() && !allowed.contains(&v) {
                return Err(ApiError::bad(format!(
                    "invalid {key} for {protocol}: allowed {}", allowed.join("/"))));
            }
        }
    }
    if let Some(port) = port {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
    }
    // Hysteria2 UDP collision vs WireGuard/AmneziaWG, on effective
    // values, whichever side is being edited. Equal TCP ports
    // (MTProto etc.) never collide with the UDP listener.
    {
        let map = settings::get_all(&pool).await;
        let wg = settings::protocol_settings(&map, "wireguard");
        let hy2 = settings::protocol_settings(&map, "hysteria2");
        let (eff_hy2_enabled, eff_hy2_port, eff_wg_enabled, eff_wg_port,
             eff_awg_enabled, eff_awg_port) = if protocol == "hysteria2" {
            (enabled.unwrap_or(hy2.enabled), port.unwrap_or(hy2.port),
             wg.enabled, wg.port, wg.awg_enabled, wg.awg_port)
        } else if protocol == "wireguard" {
            (hy2.enabled, hy2.port,
             enabled.unwrap_or(wg.enabled), port.unwrap_or(wg.port),
             awg_enabled.unwrap_or(wg.awg_enabled),
             awg_port.unwrap_or(wg.awg_port))
        } else {
            (hy2.enabled, hy2.port, wg.enabled, wg.port,
             wg.awg_enabled, wg.awg_port)
        };
        if eff_hy2_enabled {
            if let Some(msg) = hysteria2_udp_collision(eff_hy2_port,
                eff_wg_enabled, eff_wg_port, eff_awg_enabled, eff_awg_port) {
                return Err(ApiError::bad(msg));
            }
        }
    }
    // AWG/WG port collision: both are UDP listeners for the same
    // keypair; equal ports mean one silently never binds (or the AWG
    // proxy relays to itself). Validate the effective values before
    // persisting anything.
    if protocol == "wireguard" {
        let cur = settings::protocol_settings(&settings::get_all(&pool).await, "wireguard");
        let eff_awg = awg_enabled.unwrap_or(cur.awg_enabled);
        let eff_wg_port = port.unwrap_or(cur.port);
        let eff_awg_port = awg_port.unwrap_or(cur.awg_port);
        if eff_awg && eff_awg_port == eff_wg_port {
            return Err(ApiError::bad(format!(
                "awg_port {eff_awg_port} collides with wireguard port; \
                 set a distinct awg_port")));
        }
    }
    if let Some(en) = enabled {
        settings::set(&pool, &format!("proto_{protocol}_enabled"), if en { "1" } else { "0" }).await?;
    }
    if let Some(port) = port {
        if !(1..=65535).contains(&port) { return Err(ApiError::bad("port out of range")); }
        settings::set(&pool, &format!("port_{protocol}"), &port.to_string()).await?;
    }
    for (key, value) in [("transport", transport), ("security", security)] {
        if let Some(v) = value {
            settings::set(&pool, &format!("proto_{protocol}_{key}"), v.trim()).await?;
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
    if let Some(v) = awg_enabled {
        settings::set(&pool, &format!("proto_{protocol}_awg"),
            if v { "1" } else { "0" }).await?;
    }
    if let Some(v) = awg_port {
        if !(1..=65535).contains(&v) { return Err(ApiError::bad("awg_port out of range")); }
        settings::set(&pool, &format!("proto_{protocol}_awg_port"), &v.to_string()).await?;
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
    if protocol == "mtproto" {
        if let Some(v) = mtproto_direct_sni {
            let v = v.trim();
            if !v.is_empty() && !settings::valid_host(v) {
                return Err(ApiError::bad("invalid mtproto_direct_sni"));
            }
            settings::set(&pool, "proto_mtproto_direct_sni", v).await?;
        }
        if let Some(v) = mtproto_direct_port {
            if !(1..=65535).contains(&v) {
                return Err(ApiError::bad("mtproto_direct_port out of range"));
            }
            let cur = settings::protocol_settings(
                &settings::get_all(&pool).await, "mtproto");
            if v == cur.port || v == crate::sponsor::SPONSOR_API_PORT
                || v == crate::sponsor::DIRECT_API_PORT {
                return Err(ApiError::bad(
                    "mtproto_direct_port collides with the public MTProto                      port or a telemt API port"));
            }
            settings::set(&pool, "proto_mtproto_direct_port",
                &v.to_string()).await?;
        }
        if let Some(v) = mtproto_middle_pool_size {
            if !(0..=128).contains(&v) {
                return Err(ApiError::bad(
                    "mtproto_middle_pool_size must be 0..=128 (0 = omit)"));
            }
            settings::set(&pool, "proto_mtproto_middle_pool_size",
                &v.to_string()).await?;
        }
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
    // settings so links reflect either UI — but never resurrect a
    // disabled legacy duplicate while domain inbounds of the same
    // protocol are enabled (see inbounds::legacy_sync_target).
    if crate::inbounds::INBOUND_PROTOCOLS.contains(&protocol.as_str()) {
        let (en, port, transport, security, path, host, sni) = sync;
        crate::inbounds::sync_legacy_inbound(
            &pool, &protocol, en, port, transport.as_deref(),
            security.as_deref(), path.as_deref(), host.as_deref(),
            sni.as_deref()).await;
    }
    if protocol == "sudoku" {
        if let Some(v) = httpmask_mode {
            let v = v.trim().to_ascii_lowercase();
            if !valid_sudoku_httpmask_mode(&v) {
                return Err(ApiError::bad(format!(
                    "httpmask_mode must be one of {}", SUDOKU_HTTPMASK_MODES.join("/"))));
            }
            settings::set(&pool, "proto_sudoku_httpmask_mode", &v).await?;
        }
        if let Some(v) = sudoku_verified {
            settings::set(&pool, "proto_sudoku_verified",
                if v { "1" } else { "0" }).await?;
        }
        if let Some(v) = sudoku_packed_downlink {
            settings::set(&pool, "proto_sudoku_packed_downlink",
                if v { "1" } else { "0" }).await?;
        }
        // Enabling Sudoku creates the master keypair once and derives
        // split keys for users who already have Sudoku enabled, plus
        // a disabled row for everyone else (checkbox starts off).
        let now_enabled = settings::protocol_settings(
            &settings::get_all(&pool).await, "sudoku").enabled;
        if now_enabled {
            ensure_sudoku_master(&pool).await.map_err(ApiError::internal)?;
            let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM users")
                .fetch_all(&pool).await.unwrap_or_default();
            for uid in ids {
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO user_protocols                     (user_id,protocol,credential,extra_json,enabled)                      VALUES(?,'sudoku','','{}',0)")
                    .bind(uid).execute(&pool).await;
                ensure_sudoku_user_credential(&pool, uid).await
                    .map_err(ApiError::internal)?;
            }
        }
    }
    if protocol == "hysteria2" {
        if let Some(v) = hysteria2_verified {
            settings::set(&pool, "proto_hysteria2_verified",
                if v { "1" } else { "0" }).await?;
        }
        for (key, value) in [("cert_path", cert_path), ("key_path", key_path)] {
            if let Some(v) = value {
                let v = v.trim();
                if v.len() > 512 || v.contains(['\n', '\r', '\0'])
                    || (!v.is_empty() && !v.starts_with('/')) {
                    return Err(ApiError::bad(format!(
                        "{key} must be an absolute path or empty")));
                }
                settings::set(&pool,
                    &format!("proto_hysteria2_{key}"), v).await?;
            }
        }
        // Enabling backfills a disabled row (fresh credential) for
        // every existing user; existing rows are never overwritten.
        let now_enabled = settings::protocol_settings(
            &settings::get_all(&pool).await, "hysteria2").enabled;
        if now_enabled {
            ensure_hysteria2_backfill(&pool).await
                .map_err(ApiError::internal)?;
        }
    }
    audit::log(&pool, Some(ctx.admin_id), "protocol.update", &protocol, "").await;
    let map = settings::get_all(&pool).await;
    Ok(Json(settings::protocol_json(&map, &protocol)))
}

/// Truly-active users for a protocol core config: protocol enabled
/// for the user AND user enabled, already started, not expired and
/// with volume left (mirrors users::user_status_at == "active").
/// Anything less must not reach a core: an expired/not-started peer
/// left in the WireGuard endpoint keeps connecting until maintenance
/// happens to disable the account. `inbound_id` applies the per-user
/// inbound selection (no rows = all inbounds) for core_config.
/// Corrupt extra_json is a hard error, never an empty peer.
pub async fn active_server_users(pool: &sqlx::SqlitePool, protocol: &str,
    inbound_id: Option<i64>) -> ApiResult<Vec<ServerUser>>
{
    use sqlx::Row;
    let at = crate::now();
    let rows = sqlx::query(
        "SELECT u.username AS username, up.credential AS credential, up.extra_json AS extra_json \
         FROM user_protocols up JOIN users u ON u.id=up.user_id \
         WHERE up.protocol=? AND up.enabled=1 AND u.enabled=1 \
           AND (u.start_at IS NULL OR u.start_at<=?) \
           AND (u.expires_at IS NULL OR u.expires_at=0 OR u.expires_at>?) \
           AND (u.volume_limit_bytes=0 \
                OR u.upload_bytes+u.download_bytes<u.volume_limit_bytes) \
           AND (? IS NULL \
                OR NOT EXISTS (SELECT 1 FROM user_inbounds ui WHERE ui.user_id=u.id) \
                OR EXISTS (SELECT 1 FROM user_inbounds ui \
                           WHERE ui.user_id=u.id AND ui.inbound_id=?)) \
         ORDER BY u.id")
        .bind(protocol).bind(at).bind(at).bind(inbound_id).bind(inbound_id)
        .fetch_all(pool).await?;
    let mut users = Vec::new();
    for r in &rows {
        let username: String = r.get("username");
        // Decrypt only for core config generation; failure is a clear
        // error, never ciphertext/empty credentials in the config.
        let credential = secrets::decrypt_secret(&r.get::<String, _>("credential"))
            .map_err(|e| ApiError::internal(
                format!("credential for {protocol} user {username}: {e}")))?;
        let extra: Value = serde_json::from_str(&r.get::<String, _>("extra_json"))
            .map_err(|e| ApiError::internal(format!(
                "corrupt extra_json for {protocol} user {username}: {e}")))?;
        users.push(ServerUser { username, credential, extra });
    }
    Ok(users)
}

/// GET /api/protocols/{protocol}/server-config — the REAL core config
/// (WG server private key, mtg secret, user credentials), so it is
/// owner/admin only. A redacted config here was useless to the sync
/// scripts and only invited hand-copying stale host configs.
pub async fn get_server_config(
    State(state): State<crate::AppState>, Extension(ctx): Extension<AdminCtx>,
    Path(protocol): Path<String>,
) -> ApiResult<Json<Value>> {
    if !ctx.is_full() {
        return Err(ApiError::forbidden(
            "server-config is owner/admin only (contains core secrets)"));
    }
    if !is_protocol(&protocol) { return Err(ApiError::not_found("unknown protocol")); }
    let pool = state.pool().await;
    if protocol == "sudoku" {
        // Master keypair is created on first use (admin-only here);
        // active users get their split key derived if missing.
        ensure_sudoku_master(&pool).await.map_err(ApiError::internal)?;
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT user_id FROM user_protocols              WHERE protocol='sudoku' AND enabled=1")
            .fetch_all(&pool).await.unwrap_or_default();
        for uid in ids {
            ensure_sudoku_user_credential(&pool, uid).await
                .map_err(ApiError::internal)?;
        }
    }
    let map = settings::get_all(&pool).await;
    let ps = settings::protocol_settings(&map, &protocol);
    let port = ps.port;
    let mut users = active_server_users(&pool, &protocol, None).await?;
    if protocol == "sudoku" {
        // Separate Sudoku-section users join the same sidecar
        // whitelist; main users with sudoku enabled keep working.
        users.extend(crate::sudoku_users::active_server_users(&pool).await?);
    }
    let wg_priv = if protocol == "wireguard" {
        settings::wg_server_private(&pool).await.map_err(ApiError::internal)?
    } else { String::new() };
    let mut cfg = server_config_with_settings(&protocol, port, &users, &wg_priv, Some(&ps)).map_err(ApiError::bad)?;
    if protocol == "mtproto" {
        // Full sponsor-channel config (all secret groups + ad tags).
        cfg = crate::sponsor::server_config(&pool).await?;
    }
    if protocol == "sudoku" {
        // Controller secret only in this admin-only response (the
        // sync script writes it into the sidecar config, mode 600).
        let (_, _, controller_secret) = ensure_sudoku_master(&pool).await
            .map_err(ApiError::internal)?;
        cfg["secret"] = json!(controller_secret);
    }
    validate_server_config(&protocol, &cfg).map_err(ApiError::internal)?;
    let mut body = json!({"protocol": protocol, "config": cfg});
    if protocol == "hysteria2" {
        body["hysteria2_enabled"] = json!(ps.enabled);
        body["hysteria2_verified"] = json!(ps.hysteria2_verified);
    }
    if protocol == "sudoku" {
        body["sudoku_enabled"] = json!(ps.enabled);
        body["sudoku_verified"] = json!(ps.sudoku_verified);
        body["sudoku_config_json"] = json!(serde_json::to_string_pretty(&cfg)
            .unwrap_or_default());
    }
    if protocol == "mtproto" {
        body["telemt_config_toml"] = body["config"]["telemt_config_toml"].clone();
        body["mtg_config_toml"] = body["config"]["mtg_config_toml"].clone();
        body["telemt_direct_config_toml"] =
            body["config"]["telemt_direct_config_toml"].clone();
        body["mtproto_split"] = body["config"]["mtproto_split"].clone();
        body["mtproto_enabled"] = json!(ps.enabled);
    }
    if protocol == "wireguard" && ps.enabled && ps.awg_enabled {
        // amneziawg-go server conf for scripts/sync_awg.py. Carries the
        // server private key: owner/admin only, like the config above.
        // Absent when WG or AWG is disabled, which sync_awg treats as
        // "remove the conf and stop the sidecar".
        let wg_pub = settings::wg_server_public(&pool).await.map_err(ApiError::internal)?;
        body["awg_config"] = json!(amneziawg_server_config(
            ps.awg_port, port, &users, &wg_priv, &wg_pub, ps.mtu)
            .map_err(ApiError::bad)?);
        body["awg_port"] = json!(ps.awg_port);
    }
    Ok(Json(body))
}

/// Client-facing plain-WireGuard endpoint host. An explicit
/// per-protocol host wins; otherwise the front domain
/// (VIREON_FRONT_DOMAIN, the direct domain whose allocated UDP
/// ports reach this server) is used before the global host
/// setting — the global host is often the HTTPS-proxy/panel
/// domain, which does not forward UDP, so a WG endpoint on it
/// can never handshake. AmneziaWG already preferred the front
/// domain; plain WG now falls back the same way. Empty result
/// means nothing usable is configured (diagnostics warns).
pub fn wireguard_endpoint_host(proto_host: &str, global_host: &str,
                               front_domain: &str) -> String {
    direct_endpoint_host(proto_host, global_host, front_domain, "")
}

/// True for the Altare HTTPS-proxy ingress domain. It forwards
/// HTTP/WebSocket to the panel; UDP (WireGuard/AmneziaWG/
/// Hysteria2) and raw allocated-port traffic must dial the host
/// IP (or an own domain resolving to it), never this name.
pub fn is_go_altare_host(host: &str) -> bool {
    let h = host_for_check(host);
    h == "go.altare.global" || h.ends_with(".go.altare.global")
}

/// Client-facing host for direct (non-front) protocols:
/// WireGuard/AmneziaWG/Hysteria2/Sudoku and non-shared MTProto.
/// An explicit per-protocol host wins unless it is the go.altare
/// proxy domain and a host IP is known; then the configured
/// entry_public_ip, an IP global host, a non-proxy front domain,
/// and only lastly the global host. Previously WG/AWG preferred
/// the front domain unconditionally and Hysteria2/MTProto fell
/// back to the global (panel proxy) domain, so on a go.altare
/// deployment every UDP/raw link dialled an ingress that does
/// not forward it while TCP front configs kept working.
pub fn direct_endpoint_host(proto_host: &str, global_host: &str,
                            front_domain: &str,
                            entry_public_ip: &str) -> String {
    let proto = proto_host.trim();
    let entry_ip = entry_public_ip.trim();
    let entry_ip = if entry_ip.parse::<std::net::IpAddr>().is_ok() {
        entry_ip } else { "" };
    if !proto.is_empty() && !(is_go_altare_host(proto) && !entry_ip.is_empty()) {
        return proto.to_string();
    }
    if !entry_ip.is_empty() { return entry_ip.to_string(); }
    let global = global_host.trim();
    if global.parse::<std::net::IpAddr>().is_ok() {
        return global.to_string();
    }
    let front = front_domain.trim();
    if !front.is_empty() && !is_go_altare_host(front) {
        return front.to_string();
    }
    if !proto.is_empty() { return proto.to_string(); }
    global.to_string()
}

/// MTProto link host: shared-front mode (public port == front
/// port, nginx stream SNI split) intentionally dials the front
/// domain; any other port is a direct allocated TCP port and
/// follows direct_endpoint_host.
pub fn mtproto_endpoint_host(proto_host: &str, global_host: &str,
                             front_domain: &str, entry_public_ip: &str,
                             port: i64, front_port: i64) -> String {
    if port == front_port {
        let proto = proto_host.trim();
        if !proto.is_empty() { return proto.to_string(); }
        let front = front_domain.trim();
        if !front.is_empty() { return front.to_string(); }
    }
    direct_endpoint_host(proto_host, global_host, front_domain,
                         entry_public_ip)
}

/// Normalise a configured host for the diagnostics checks below:
/// lowercase, no scheme/path/port, no trailing dot.
fn host_for_check(host: &str) -> String {
    let h = host.trim().to_lowercase();
    let h = h.split("://").last().unwrap_or(&h);
    let h = h.split('/').next().unwrap_or(h);
    let h = h.rsplit('@').next().unwrap_or(h);
    // Strip :port (but keep bare IPv6 literals intact).
    let h = match h.rsplit_once(':') {
        Some((name, port)) if !name.contains(':')
            && port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => name,
        _ => h,
    };
    h.trim_end_matches('.').to_string()
}

/// WireGuard/AmneziaWG diagnostics warnings for the *effective*
/// endpoint host (after the front-domain fallback) and ports.
/// `allocated` is the parsed VIREON_ALLOCATED_PORTS set when that
/// env is present/non-empty; None = host allocations unknown, so
/// no allocation warning is invented. Pure for unit tests.
pub fn wireguard_diagnostics_warnings(
    host: &str, port: i64, awg_enabled: bool, awg_port: i64,
    allocated: Option<&std::collections::BTreeSet<i64>>,
) -> Vec<String> {
    let mut warnings = vec![];
    let h = host_for_check(host);
    if h.is_empty() || h == "example.com" {
        warnings.push("wireguard endpoint host not configured \
            (empty/example.com): set the WireGuard host or \
            VIREON_FRONT_DOMAIN to a domain/IP whose UDP port \
            reaches this server; client links cannot connect".into());
    } else if h == "go.altare.global" || h.ends_with(".go.altare.global") {
        warnings.push("wireguard endpoint host is a go.altare.global \
            HTTPS-proxy domain: that ingress does not forward UDP, \
            so WireGuard/AmneziaWG handshakes cannot reach the \
            server; set the WireGuard host (or VIREON_FRONT_DOMAIN) \
            to the direct front domain/IP with the allocated UDP \
            port".into());
    }
    if awg_enabled && awg_port == port {
        warnings.push(format!(
            "amneziawg port {awg_port} collides with the plain \
             wireguard port: the AWG proxy/sidecar and sing-box \
             cannot both listen on UDP {port}; set a distinct \
             awg_port"));
    }
    if let Some(allocated) = allocated {
        if !allocated.contains(&port) {
            warnings.push(format!(
                "wireguard UDP port {port} is not in \
                 VIREON_ALLOCATED_PORTS: the host does not forward \
                 it from outside, so clients cannot handshake; \
                 move WireGuard to an allocated port or fix \
                 VIREON_ALLOCATED_PORTS"));
        }
        if awg_enabled && !allocated.contains(&awg_port) {
            warnings.push(format!(
                "amneziawg UDP port {awg_port} is not in \
                 VIREON_ALLOCATED_PORTS: the host does not forward \
                 it from outside, so AmneziaWG clients cannot \
                 handshake; move awg_port to an allocated port or \
                 fix VIREON_ALLOCATED_PORTS"));
        }
    }
    warnings
}


/// Which core binary actually serves a protocol, and which sync
/// engine reports its version. Version display is per core, never
/// guessed: until that engine's sync script reports `core_version`
/// (probed from the binary, e.g. `sing-box version`), the panel
/// shows it as not reported.
pub fn core_for_protocol(protocol: &str) -> (&'static str, &'static str) {
    match protocol {
        "mtproto" => ("mtproto", "telemt"),
        "sudoku" => ("sudoku", "sudoku"),
        _ => ("singbox", "sing-box"),
    }
}

/// Sanitize a reported core version string (first line, bounded,
/// no control chars). Empty means "not reported".
pub fn clean_core_version(v: Option<String>) -> String {
    v.unwrap_or_default().lines().next().unwrap_or("")
        .chars().filter(|c| !c.is_control()).take(80)
        .collect::<String>().trim().to_string()
}

#[derive(Deserialize, Default)]
pub struct SyncStatusBody {
    pub engine: String,
    pub status: String,
    pub error: Option<String>,
    pub config_hash: Option<String>,
    pub capability: Option<String>,
    pub restart_cmd_empty: Option<bool>,
    /// Version probed from the core binary by the sync script
    /// (e.g. first line of `sing-box version`). Omit/empty keeps
    /// the previously reported version.
    pub core_version: Option<String>,
    /// Hysteria2 core cert fingerprint reported by sync_inbounds
    /// after minting/verifying the cert (public fingerprint, not
    /// a secret). Lets diagnostics show the exact pin to save.
    pub hysteria2_pin: Option<String>,
}

/// POST /api/sync-status — host sync scripts report their result so
/// sync failures/timeouts/empty restart commands/config hash/core
/// capability are visible in diagnostics instead of only in watcher
/// logs. Owner/admin only (same trust as core config fetch).
pub async fn sync_status(State(state): State<crate::AppState>,
                         Extension(ctx): Extension<AdminCtx>,
                         Json(body): Json<SyncStatusBody>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_full() {
        return Err(ApiError::forbidden("owner/admin only"));
    }
    let engine = body.engine.trim().to_ascii_lowercase();
    if !["singbox", "xray", "mtproto", "awg", "sudoku", "nginx"]
        .contains(&engine.as_str()) {
        return Err(ApiError::bad("unknown sync engine"));
    }
    let status = body.status.trim().to_ascii_lowercase();
    if !["ok", "unchanged", "applied", "error", "timeout", "checking"]
        .contains(&status.as_str()) {
        return Err(ApiError::bad("unknown sync status"));
    }
    let pool = state.pool().await;
    let clean = |v: Option<String>| v.unwrap_or_default()
        .chars().take(500).collect::<String>();
    settings::set(&pool, &format!("sync_{engine}_status"), &status).await?;
    settings::set(&pool, &format!("sync_{engine}_error"),
                  &clean(body.error)).await?;
    settings::set(&pool, &format!("sync_{engine}_config_hash"),
                  &clean(body.config_hash)).await?;
    settings::set(&pool, &format!("sync_{engine}_capability"),
                  &clean(body.capability)).await?;
    settings::set(&pool, &format!("sync_{engine}_restart_cmd_empty"),
                  if body.restart_cmd_empty.unwrap_or(false) { "1" } else { "0" }).await?;
    let core_version = clean_core_version(body.core_version);
    if !core_version.is_empty() {
        settings::set(&pool, &format!("sync_{engine}_core_version"),
                      &core_version).await?;
    }
    if let Some(pin) = body.hysteria2_pin.as_deref()
        .and_then(settings::normalize_pinned_ca256) {
        settings::set(&pool, &format!("sync_{engine}_hysteria2_pin"),
                      &pin).await?;
    }
    settings::set(&pool, &format!("sync_{engine}_at"),
                  &crate::now().to_string()).await?;
    Ok(Json(json!({"ok": true, "engine": engine, "status": status})))
}

/// GET /api/protocols/diagnostics — per-protocol real state: settings,
/// service, last health-check result (persisted by health-check:
/// last_checked/status/latency/error), and config warnings that would
/// silently break clients. No credentials are included.
pub async fn diagnostics(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let global_host = map.get("host").cloned().unwrap_or_default();
    let front = crate::inbounds::effective_front_domain_from_map(&map);
    // Host allocations are only known when the operator declares
    // them; absent/empty env = unknown, never warn on a guess.
    let allocated_raw = std::env::var("VIREON_ALLOCATED_PORTS")
        .unwrap_or_default();
    let allocated = if allocated_raw.trim().is_empty() { None }
        else { Some(crate::inbounds::parse_allocated_ports(&allocated_raw)) };
    let items: Vec<Value> = PROTOCOLS.iter().map(|p| {
        let ps = settings::protocol_settings(&map, p);
        // Report the effective dial host clients actually get:
        // direct protocols resolve to host IP / own domain (never
        // the go.altare proxy domain when an IP is known),
        // shared-front MTProto keeps the front domain.
        let entry_ip = map.get("entry_public_ip").cloned()
            .unwrap_or_default();
        let host = if *p == "mtproto" {
            mtproto_endpoint_host(&ps.host, &global_host, &front,
                &entry_ip, ps.port, crate::inbounds::front_port())
        } else if matches!(*p, "wireguard" | "hysteria2" | "sudoku") {
            direct_endpoint_host(&ps.host, &global_host, &front,
                                 &entry_ip)
        } else if ps.host.is_empty() { global_host.clone() }
        else { ps.host.clone() };
        let mut warnings: Vec<String> = vec![];
        if *p == "wireguard" {
            warnings.extend(wireguard_diagnostics_warnings(
                &host, ps.port, ps.awg_enabled, ps.awg_port,
                allocated.as_ref()));
        } else if host.is_empty() || host == "example.com" {
            warnings.push("host not configured (example.com): client links cannot connect".into());
        }
        if *p == "hysteria2" && host.parse::<std::net::IpAddr>().is_ok() && ps.sni.is_empty() {
            warnings.push("hysteria2 host is an IP with no SNI: set sni to the cert name".into());
        }
        if matches!(*p, "hysteria2" | "sudoku") && is_go_altare_host(&host) {
            warnings.push(format!(
                "{p} dial host is a go.altare.global HTTPS-proxy                  domain: allocated UDP/raw traffic does not reach                  the core through it; set the {p} host or                  entry_public_ip to the host IP"));
        }
        if matches!(*p, "hysteria2" | "mtproto" | "sudoku") {
            if let Some(allocated) = &allocated {
                // Shared-front MTProto rides the front allocation.
                let shared_front = *p == "mtproto"
                    && ps.port == crate::inbounds::front_port();
                if !allocated.contains(&ps.port) && !shared_front {
                    warnings.push(format!(
                        "{p} port {} is not in                          VIREON_ALLOCATED_PORTS: the host does not                          forward it from outside; move {p} to an                          allocated port or fix VIREON_ALLOCATED_PORTS",
                        ps.port));
                }
            }
        }
        if *p == "hysteria2" && ps.enabled {
            let sync_pin = map.get("sync_singbox_hysteria2_pin")
                .cloned().unwrap_or_default();
            if !sync_pin.is_empty() && ps.pinned_ca256.is_empty() {
                warnings.push(format!(
                    "hysteria2 core cert fingerprint reported by                      sync is {sync_pin}: save it as pinned_ca256                      so Xray clients accept the self-signed node"));
            } else if !sync_pin.is_empty()
                && sync_pin != ps.pinned_ca256 {
                warnings.push(format!(
                    "hysteria2 pinned_ca256 does not match the                      core cert fingerprint reported by sync                      ({sync_pin}): clients with the pin reject                      the core; update pinned_ca256 or restore                      the pinned cert"));
            }
            if ps.cert_path.trim().is_empty()
                || ps.key_path.trim().is_empty() {
                warnings.push("hysteria2 cert_path/key_path unset:                     core uses /etc/vireon/cert.pem + key.pem; sync                     mints the persistent cert there when writable,                     otherwise set explicit persistent paths".into());
            }
        }
        if *p == "mtproto"
            && ps.port == crate::inbounds::front_port()
            && crate::inbounds::front_port() != 443 {
            warnings.push(format!(
                "mtproto shares the front port {}: nginx stream                  ssl_preread map must route sponsor SNI {} and                  direct SNI {} to the telemt instances, default                  to the HTTPS front; a stale map sends Telegram                  to the web front (connects, no data)",
                ps.port, effective_mtproto_sni(&ps.sni),
                crate::sponsor::effective_direct_sni(
                    &ps.mtproto_direct_sni, &ps.sni).0));
        }
        if *p == "hysteria2" && ps.insecure && ps.pinned_ca256.is_empty() {
            warnings.push("hysteria2 insecure without pinnedCA256: Xray 26.2.6+ clients block self-signed nodes; set pinned_ca256 to the core cert SHA256 fingerprint".into());
        }
        if *p == "hysteria2" && (ps.up_mbps > 0 || ps.down_mbps > 0) {
            warnings.push("hysteria2 Brutal bandwidth pinned: rates above the real link inflate ping; 0 = BBR".into());
        }
        if *p == "hysteria2" && ps.enabled && !ps.hysteria2_verified {
            warnings.push("hysteria2 gated: enabled but not verified; subscription links are withheld until an admin confirms a real phone test (hysteria2_verified)".into());
        }
        if *p == "hysteria2" && ps.insecure {
            warnings.push("hysteria2 insecure=1: clients skip cert chain verification; keep the pinnedCA256 pin set so only the core cert is accepted".into());
        }
        if *p == "hysteria2" && ps.obfs_password.is_empty() {
            warnings.push("hysteria2 obfs off: QUIC fingerprint visible to DPI; set obfs_password (salamander) on DPI-heavy networks (Iran) and the same password on the core inbound".into());
        }
        if *p == "wireguard" && ps.awg_enabled {
            warnings.push("amneziawg on: requires scripts/awg_server.sh listening on the AWG UDP port (amneziawg-go TUN where available, userspace AWG proxy to plain WireGuard where /dev/net/tun is missing); without it the AmneziaWG config will not connect".into());
        }
        if *p == "wireguard" && ps.wg_ws {
            warnings.push("wireguard wg_ws on: requires server-side WebSocket tunnel endpoint (wstunnel) forwarding to the WG UDP port; plain UDP endpoint alone will not connect".into());
        }
        if *p == "mtproto" && ps.mtproto_secret.is_empty() {
            warnings.push("mtproto shared secret not configured: tg:// links cannot match the telemt core".into());
        }
        if *p == "mtproto" && !ps.sponsor_channel.is_empty() && ps.adtag.is_empty() {
            warnings.push("sponsor channel set but no adtag: Telegram will not show it until the @MTProxybot adtag is saved".into());
        }
        if *p == "mtproto" && ps.mtproto_direct_port == ps.port {
            warnings.push("mtproto_direct_port equals port_mtproto: direct instance would collide with the front/sponsor listener".into());
        }
        if *p == "mtproto" && !ps.mtproto_direct_sni.is_empty()
            && ps.mtproto_direct_sni.eq_ignore_ascii_case(
                crate::sponsor::effective_sponsor_sni(&ps.sni)) {
            warnings.push("mtproto_direct_sni equals the sponsor SNI: panel falls back to a distinct default so nginx can split instances".into());
        }
        if *p == "mtproto" && ps.sni.is_empty() {
            warnings.push("mtproto SNI empty: panel uses the default FakeTLS SNI dl.google.com for links, telemt and nginx; set sni to override".into());
        }
        if *p == "sudoku" && ps.enabled && !ps.sudoku_verified {
            warnings.push("sudoku experimental: enabled but not verified; subscription links are withheld until an admin confirms a real phone test (sudoku_verified)".into());
        }
        if *p == "sudoku" && ps.enabled {
            warnings.push("sudoku traffic is counted only when the agent polls the sidecar controller (VIREON_SUDOKU_URL/VIREON_SUDOKU_SECRET); without it Sudoku usage is NOT counted toward volume".into());
            warnings.push("sudoku overhead is ~4x on the wire (pure downlink) plus padding; UDP rides UDP-over-TCP; client/server clocks must be within ~60s".into());
        }
        if matches!(*p, "vless" | "vmess" | "trojan" | "shadowsocks") && ps.transport == "ws" && ps.path.is_empty() {
            warnings.push("ws transport with empty path: reverse proxies usually need a path".into());
        }
        let get = |k: &str| map.get(&format!("diag_{p}_{k}")).cloned().unwrap_or_default();
        // Sync visibility: last sync report per engine (scripts POST
        // /api/sync-status). A failed/timed-out sync or an empty
        // restart command is a config_error, never silent green.
        let (engine, core_name) = core_for_protocol(p);
        let sget = |k: &str| map.get(&format!("sync_{engine}_{k}"))
            .cloned().unwrap_or_default();
        let sync_status = sget("status");
        let sync_error = sget("error");
        let restart_empty = sget("restart_cmd_empty") == "1";
        if ps.enabled && (sync_status == "error" || sync_status == "timeout") {
            warnings.push(format!(
                "last {engine} sync {sync_status}: {sync_error}"));
        }
        if ps.enabled && restart_empty {
            warnings.push(format!(
                "{engine} sync restart command is empty: running core                  may keep the old config"));
        }
        // Health model: disabled/gated neutral; config_error for
        // broken config/sync; data_disruption when probe/connect
        // evidence shows no data path; running ONLY with real
        // transfer evidence (diag status "running" is set solely by
        // a data-plane probe, never by enabled/TCP-connect);
        // otherwise needs_review.
        let gated = (*p == "hysteria2" && !ps.hysteria2_verified)
            || (*p == "sudoku" && !ps.sudoku_verified);
        let diag_age = crate::now() - get("last_checked").parse::<i64>().unwrap_or(0);
        let diag_status = if diag_age > 900 { String::new() } else { get("status") };
        let health_state = if !ps.enabled || gated { "disabled" }
            else if sync_status == "error" || sync_status == "timeout"
                || restart_empty
                || (*p == "mtproto" && ps.mtproto_secret.is_empty())
                || host.is_empty() || host == "example.com" {
                "config_error"
            } else if matches!(diag_status.as_str(), "data_disruption"|"unreachable"|"degraded")
                || diag_status == "offline" { "data_disruption" }
            else if diag_status == "running" { "running" }
            else if diag_status == "checking" { "checking" }
            else { "needs_review" };
        let core_version = {
            let v = sget("core_version");
            if v.is_empty() { Value::Null } else { json!(v) }
        };
        json!({
            "protocol": p, "enabled": ps.enabled, "host": host, "port": ps.port,
            "transport": ps.transport, "security": ps.security, "path": ps.path,
            "sni": if *p == "mtproto" { effective_mtproto_sni(&ps.sni).to_string() } else { ps.sni.clone() },
            "insecure": ps.insecure, "pinned_ca256": ps.pinned_ca256,
            "mtu": ps.mtu, "keepalive": ps.keepalive, "dns": ps.dns,
            "up_mbps": ps.up_mbps, "down_mbps": ps.down_mbps,
            "obfs_enabled": !ps.obfs_password.is_empty(), "wg_ws": ps.wg_ws,
            "awg_enabled": ps.awg_enabled, "awg_port": ps.awg_port,
            "httpmask_mode": ps.sudoku_httpmask_mode,
            "sudoku_verified": ps.sudoku_verified,
            "sudoku_configured": ps.sudoku_configured,
            "hysteria2_verified": ps.hysteria2_verified,
            "cert_path": ps.cert_path, "key_path": ps.key_path,
            "experimental": matches!(*p, "sudoku" | "hysteria2"),
            "service": service_for(p),
            "health_state": health_state,
            "status": health_state,
            "core": core_name,
            "core_version": core_version.clone(),
            "sync": {
                "engine": engine,
                "core_version": core_version,
                "status": if sync_status.is_empty() { Value::Null } else { json!(sync_status) },
                "error": if sync_error.is_empty() { Value::Null } else { json!(sync_error) },
                "config_hash": sget("config_hash"),
                "capability": sget("capability"),
                "restart_cmd_empty": restart_empty,
                "at": sget("at").parse::<i64>().unwrap_or(0),
            },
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
        assert_eq!(creds.len(), 8);
        // Sudoku credential is derived from the master key, not
        // generated standalone; covered by sudoku_* tests below.
        for (proto, cred, extra) in creds.iter().filter(|(p, _, _)| p != "sudoku") {
            let ctx = LinkCtx { host: "example.com", port: settings::default_port(proto),
                name: "alice", wg_server_public: "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                transport: "", security: "", path: "", sni: "", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
            let link = client_link(proto, cred, extra, &ctx).unwrap();
            validate_link(proto, &link).unwrap_or_else(|e| panic!("{proto} link invalid: {e} ({link})"));
            let cfg = server_config(proto, ctx.port,
                &[ServerUser { username: "alice".into(), credential: cred.clone(), extra: extra.clone() }],
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
            validate_server_config(proto, &cfg).unwrap();
        }
    }
    #[test]
    fn core_version_cleaning_and_mapping() {
        assert_eq!(core_for_protocol("vless"), ("singbox", "sing-box"));
        assert_eq!(core_for_protocol("wireguard"), ("singbox", "sing-box"));
        assert_eq!(core_for_protocol("mtproto"), ("mtproto", "telemt"));
        assert_eq!(core_for_protocol("sudoku"), ("sudoku", "sudoku"));
        assert_eq!(clean_core_version(Some(
            "sing-box version 1.11.0\nEnvironment: go1.23".into())),
            "sing-box version 1.11.0");
        assert_eq!(clean_core_version(None), "");
        assert_eq!(clean_core_version(Some("  \n".into())), "");
        assert!(clean_core_version(Some("x".repeat(200))).len() <= 80);
    }
    #[test]
    fn link_prefixes() {
        let creds: Vec<_> = generate_credentials(1).into_iter()
            .filter(|(p, _, _)| p != "sudoku").collect();
        let expect = ["vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "wireguard://", "tg://proxy?"];
        for ((proto, cred, extra), pre) in creds.iter().zip(expect) {
            let ctx = LinkCtx { host: "h.example.com", port: 443, name: "bob", wg_server_public: "AAAA",
                transport: "", security: "", path: "", sni: "", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
            assert!(client_link(proto, cred, extra, &ctx).unwrap().starts_with(pre), "{proto}");
        }
    }
    #[test]
    fn alpn_fp_per_transport_and_xhttp_front_mode() {
        // Concealment defaults: fp=chrome, SNI/Host = front domain,
        // alpn h2 for grpc/xhttp, http/1.1 for ws/httpupgrade.
        for (transport, alpn) in [("ws", "alpn=http%2F1.1"),
                                  ("httpupgrade", "alpn=http%2F1.1"),
                                  ("grpc", "alpn=h2"),
                                  ("xhttp", "alpn=h2")] {
            let ctx = LinkCtx { host: "front.example.com", port: 25235,
                name: "bob", wg_server_public: "", transport,
                security: "tls", path: "/api/v1/abc123",
                sni: "front.example.com", insecure: false,
                pinned_ca256: "", mtu: 1280, keepalive: 25,
                dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
                obfs_password: "", wg_ws: false,
                reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
            let link = client_link("vless",
                "11111111-2222-3333-4444-555555555555", &json!({}), &ctx).unwrap();
            for want in ["@front.example.com:25235?", "fp=chrome", alpn,
                         "sni=front.example.com"] {
                assert!(link.contains(want), "{transport} missing {want}: {link}");
            }
            assert!(!link.contains("vireon"), "{link}");
            if transport != "grpc" {
                assert!(link.contains("host=front.example.com"), "{link}");
            }
            if transport == "xhttp" {
                // No CDN front env in tests: auto, never packet-up.
                assert!(link.contains("mode=auto"), "{link}");
            }
        }
        // VMess carries the same alpn split in its JSON payload.
        for (transport, alpn) in [("ws", "http/1.1"), ("xhttp", "h2"),
                                  ("grpc", "h2"), ("httpupgrade", "http/1.1")] {
            let ctx = LinkCtx { host: "front.example.com", port: 25235,
                name: "bob", wg_server_public: "", transport,
                security: "tls", path: "/api/v1/abc123", sni: "",
                insecure: false, pinned_ca256: "", mtu: 1280,
                keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
                obfs_password: "", wg_ws: false,
                reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
            let link = client_link("vmess",
                "11111111-2222-3333-4444-555555555555", &json!({}), &ctx).unwrap();
            let cfg: Value = serde_json::from_slice(
                &B64.decode(link.trim_start_matches("vmess://")).unwrap()).unwrap();
            assert_eq!(cfg["alpn"], alpn, "{transport}");
            assert_eq!(cfg["fp"], "chrome", "{transport}");
            assert_eq!(cfg["sni"], "front.example.com", "{transport}");
            assert_eq!(cfg["port"], "25235", "{transport}");
        }
        // packet-up only behind a CDN front on :443.
        assert_eq!(xhttp_link_mode(true, 443), "packet-up");
        assert_eq!(xhttp_link_mode(true, 25235), "auto");
        assert_eq!(xhttp_link_mode(false, 443), "auto");
        assert_eq!(xhttp_link_mode(false, 25235), "auto");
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
                obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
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
            obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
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
            sni: "panel.example.com", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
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
            obfs_password: "s3cret obfs", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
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
            dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: true, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
        let conf = wireguard_client_config("cHJpdmF0ZWtleQ==",
            &json!({"address": "10.66.0.3/32"}), &ctx);
        assert!(conf.contains("WG-over-WebSocket"), "{conf}");
        assert!(conf.contains("wss://panel.example.com/wg-ws"), "{conf}");
        let mut map = std::collections::HashMap::new();
        map.insert("proto_wireguard_wg_ws".to_string(), "1".to_string());
        assert!(settings::protocol_settings(&map, "wireguard").wg_ws);
    }
    #[test]
#[test]
    fn amneziawg_params_link_conf_and_server_agree() {
        let pubkey = "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let awg = awg_params(pubkey);
        assert_eq!(awg, awg_params(pubkey), "deterministic");
        assert_ne!(awg, awg_params("b3RoZXJwdWJrZXkAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!((4..=12).contains(&awg.jc));
        assert!(awg.jmin < awg.jmax && awg.jmax < 1280);
        assert_ne!(awg.s1 + 56, awg.s2);
        let hs = [awg.h1, awg.h2, awg.h3, awg.h4];
        for (i, h) in hs.iter().enumerate() {
            assert!(*h > 4, "magic header must not be plain WG type");
            assert!(!hs[..i].contains(h), "magic headers distinct");
        }
        let extra = json!({"address": "10.66.0.8/32", "public_key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="});
        let ctx = LinkCtx { host: "vireon.example.com", port: 25404,
            name: "Czechia | WireGuard AmneziaWG", wg_server_public: pubkey,
            transport: "", security: "", path: "", sni: "", insecure: false,
            pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1",
            up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false,
            reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
        let link = amneziawg_link("cHJpdmF0ZWtleQ==", &extra, &ctx);
        assert!(link.starts_with("amneziawg://"), "{link}");
        assert!(link.contains("@vireon.example.com:25404?"), "{link}");
        for k in ["jc=", "jmin=", "jmax=", "s1=", "s2=", "h1=", "h2=", "h3=", "h4=",
                  "mtu=1280", "keepalive=25", "dns=1.1.1.1",
                  "allowedips=0.0.0.0%2F0"] {
            assert!(link.contains(k), "link missing {k}: {link}");
        }
        let conf = amneziawg_client_config("cHJpdmF0ZWtleQ==", &extra, &ctx);
        let users = vec![ServerUser { username: "Arshia".into(),
            credential: "cHJpdmF0ZWtleQ==".into(), extra: extra.clone() }];
        let server = amneziawg_server_config(25404, 25235, &users, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", pubkey, 1280).unwrap();
        assert!(server.contains("# VireonWGUpstreamPort = 25235"));
        for line in awg.conf_lines().lines() {
            assert!(conf.contains(line), "client conf missing {line}");
            assert!(server.contains(line), "server conf missing {line}");
        }
        assert!(conf.contains("Endpoint = vireon.example.com:25404"));
        assert!(conf.contains("AllowedIPs = 0.0.0.0/0") && !conf.contains("::/0"), "{conf}");
        assert!(!link.contains("%3A%3A%2F0"), "no IPv6 allowedips: {link}");
        // AWG/WG port collision rejected.
        assert!(amneziawg_server_config(25235, 25235, &users,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", pubkey, 1280).is_err());
        assert!(conf.contains("PersistentKeepalive = 25"));
        assert!(server.contains("ListenPort = 25404"));
        assert!(server.contains("AllowedIPs = 10.66.0.8/32"));
    }

    #[test]
    fn awg_params_headers_always_distinct() {
        // Sweep many server keys: H1-H4 must ALWAYS be pairwise
        // distinct (the old fixed +1/+2/+3 bumps could land on
        // another header, e.g. h3 == h1 and h3 + 2 == h2), in
        // range, and S1+56 != S2.
        for i in 0..2000u32 {
            let key = format!("server-key-{i}");
            let awg = awg_params(&key);
            let hs = [awg.h1, awg.h2, awg.h3, awg.h4];
            for (j, h) in hs.iter().enumerate() {
                assert!(*h > 4 && *h <= 2_100_000_100,
                    "{key}: header {h} out of range");
                assert!(!hs[..j].contains(h),
                    "{key}: duplicate magic headers {hs:?}");
            }
            assert_ne!(awg.s1 + 56, awg.s2, "{key}");
            assert!(awg.jmin <= awg.jmax, "{key}");
        }
    }
    #[test]
    fn hysteria2_udp_collision_and_cert_paths() {
        // WG UDP collision, AWG UDP collision, TCP-equal allowed
        // (no TCP input exists here by design), disabled WG frees it.
        assert!(hysteria2_udp_collision(51820, true, 51820, false, 51821)
            .unwrap().contains("wireguard"));
        assert!(hysteria2_udp_collision(51821, true, 51820, true, 51821)
            .unwrap().contains("amneziawg"));
        assert!(hysteria2_udp_collision(8446, true, 51820, true, 51821)
            .is_none());
        assert!(hysteria2_udp_collision(51820, false, 51820, true, 51820)
            .is_none());
        // Cert paths: settings override, generic defaults otherwise.
        let mut map = std::collections::HashMap::new();
        let ps = settings::protocol_settings(&map, "hysteria2");
        assert!(!ps.enabled && !ps.hysteria2_verified,
            "gated defaults must be off/unverified");
        assert_eq!(settings::hysteria2_cert_paths(&ps),
            ("/etc/vireon/cert.pem".into(), "/etc/vireon/key.pem".into()));
        map.insert("proto_hysteria2_cert_path".into(),
                   "/opt/vireon-test/tls/cert.pem".into());
        map.insert("proto_hysteria2_key_path".into(),
                   "/opt/vireon-test/tls/key.pem".into());
        map.insert("proto_hysteria2_sni".into(), "example.org".into());
        let ps = settings::protocol_settings(&map, "hysteria2");
        let users = vec![ServerUser { username: "a".into(),
            credential: "pw".into(), extra: json!({}) }];
        let cfg = server_config_with_settings(
            "hysteria2", 8445, &users, "", Some(&ps)).unwrap();
        assert_eq!(cfg["tag"], "hysteria2-in");
        assert_eq!(cfg["tls"]["certificate_path"],
                   "/opt/vireon-test/tls/cert.pem");
        assert_eq!(cfg["tls"]["key_path"], "/opt/vireon-test/tls/key.pem");
        assert_eq!(cfg["tls"]["server_name"], "example.org");
        validate_server_config("hysteria2", &cfg).unwrap();
        // Empty-password user must never reach a core config.
        let bad = vec![ServerUser { username: "b".into(),
            credential: String::new(), extra: json!({}) }];
        let cfg = server_config_with_settings(
            "hysteria2", 8445, &bad, "", Some(&ps)).unwrap();
        assert!(validate_server_config("hysteria2", &cfg).is_err());
    }

    #[test]
    fn wireguard_host_fallback_and_diagnostics_warnings() {
        // Explicit proto host wins; else front domain; else global.
        assert_eq!(wireguard_endpoint_host(
            "wg.example.net", "panel.go.altare.global", "front.example.net"),
            "wg.example.net");
        assert_eq!(wireguard_endpoint_host(
            "", "panel.go.altare.global", "front.example.net"),
            "front.example.net");
        assert_eq!(wireguard_endpoint_host("", "global.example.net", ""),
            "global.example.net");
        assert_eq!(wireguard_endpoint_host("", "", ""), "");
        let allocated: std::collections::BTreeSet<i64> =
            [25235, 25404].into_iter().collect();
        // Healthy: front host, distinct allocated ports, no warnings.
        assert!(wireguard_diagnostics_warnings(
            "front.example.net", 25235, true, 25404,
            Some(&allocated)).is_empty());
        // Empty / placeholder / HTTPS-proxy hosts all warn.
        for host in ["", "example.com", "panel.go.altare.global",
                     "https://panel.go.altare.global:443/"] {
            let w = wireguard_diagnostics_warnings(
                host, 25235, false, 25404, None);
            assert_eq!(w.len(), 1, "{host}: {w:?}");
            assert!(w[0].contains("wireguard endpoint host"), "{w:?}");
        }
        // A lookalike suffix that is not the proxy domain is fine.
        assert!(wireguard_diagnostics_warnings(
            "notgo.altare.global.example.net", 25235, false, 25404,
            None).is_empty());
        // Port collision only matters while AWG is enabled.
        let w = wireguard_diagnostics_warnings(
            "front.example.net", 25235, true, 25235, None);
        assert!(w.iter().any(|x| x.contains("collides")), "{w:?}");
        assert!(wireguard_diagnostics_warnings(
            "front.example.net", 25235, false, 25235, None).is_empty());
        // Allocation check only when the env set is known.
        let w = wireguard_diagnostics_warnings(
            "front.example.net", 51820, true, 51821, Some(&allocated));
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("wireguard UDP port 51820"), "{w:?}");
        assert!(w[1].contains("amneziawg UDP port 51821"), "{w:?}");
        assert!(wireguard_diagnostics_warnings(
            "front.example.net", 51820, true, 51821, None).is_empty());
    }

        fn wireguard_subnet_consistent() {
        // Peer address, fallback address and server endpoint must share
        // the 10.66.0.0/16 subnet (10.66.0.x for the first 250 users).
        let creds = generate_credentials(1);
        let (_, _, extra) = creds.iter().find(|(p, _, _)| p == "wireguard").unwrap();
        assert_eq!(extra["address"], "10.66.0.3/32");
        let cfg = server_config("wireguard", 51820,
            &[ServerUser { username: "a".into(), credential: "k".into(), extra: extra.clone() }],
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
        assert_eq!(cfg["address"][0], "10.66.0.1/16");
        assert_eq!(cfg["peers"][0]["allowed_ips"][0], "10.66.0.3/32");
        assert_eq!(cfg["peers"][0]["public_key"], extra["public_key"]);
        validate_server_config("wireguard", &cfg).unwrap();
        // Empty/corrupt extra is an error, never an empty peer with a
        // fallback 10.66.0.2/32 address.
        assert!(server_config("wireguard", 51820,
            &[ServerUser { username: "a".into(), credential: "k".into(), extra: json!({}) }],
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").is_err());
        // Client link must carry allowedips or several clients import
        // a routeless/AmneziaWG peer and the handshake never completes.
        let ctx = LinkCtx { host: "203.0.113.10", port: 25167,
            name: "🇨🇿 Czechia | WireGuard",
            wg_server_public: "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            transport: "", security: "", path: "", sni: "", insecure: false, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
        let link = client_link("wireguard", "cHJpdmF0ZWtleQ==", extra, &ctx).unwrap();
        assert!(link.contains("allowedips=0.0.0.0%2F0&dns=1.1.1.1"), "{link}");
        assert!(!link.contains("%3A%3A%2F0"), "no IPv6 allowedips: {link}");
        assert!(link.contains("address=10.66.0.3%2F32"), "{link}");
        assert!(link.contains("mtu=1280"), "{link}");
        validate_link("wireguard", &link).unwrap();
        // Standard .conf form (the form that worked before).
        let conf = wireguard_client_config("cHJpdmF0ZWtleQ==", extra, &ctx);
        for needle in ["[Interface]", "PrivateKey = cHJpdmF0ZWtleQ==",
                       "Address = 10.66.0.3/32", "DNS = 1.1.1.1", "MTU = 1280",
                       "[Peer]", "Endpoint = 203.0.113.10:25167",
                       "AllowedIPs = 0.0.0.0/0", "PersistentKeepalive = 25"] {
            assert!(conf.contains(needle), "wg conf missing {needle}: {conf}");
        }
    }
    #[test]
    fn config_names_url_encoded_safely() {
        // Flag/country names must survive as a percent-encoded fragment.
        let ctx = LinkCtx { host: "example.com", port: 443,
            name: "🇨🇿 Czechia | VLESS", wg_server_public: "",
            transport: "", security: "", path: "", sni: "", insecure: false, pinned_ca256: "", mtu: 1280, keepalive: 25, dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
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
        assert!(no.contains("port = 25167") && no.contains("[access.users]")
            && !no.contains("ad_tag")
            && no.contains("use_middle_proxy = false"), "{no}");
        let yes = mtg_config_toml(25167, &full, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(yes.contains("ad_tag = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"")
            && yes.contains("use_middle_proxy = true"), "{yes}");
        let (secret, sni) = parse_mtproto_full_secret(&full);
        assert_eq!(secret, "0123456789abcdef0123456789abcdef");
        assert_eq!(sni, "dl.google.com");
        // Empty configured SNI must still emit FakeTLS with the
        // default telemt tls_domain, never the plain secret.
        let empty = mtproto_full_secret("0123456789abcdef0123456789abcdef", "");
        assert_eq!(empty, full);
        assert_eq!(effective_mtproto_sni("  "), "dl.google.com");
    }
    fn audit_mtproto_faketls_hy2_bw_ws_server_config() {
        let base = LinkCtx { host: "203.0.113.10", port: 25167, name: "x",
            wg_server_public: "", transport: "", security: "", path: "",
            sni: "dl.google.com", insecure: true, pinned_ca256: "", mtu: 1280, keepalive: 25,
            dns: "1.1.1.1", up_mbps: 0, down_mbps: 0, obfs_password: "", wg_ws: false, reality_public_key: "", reality_short_id: "", xhttp_mode: "" };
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
    fn wg_peer_validation_duplicates_and_corrupt() {
        let privkey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let peer = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
        let user = |name: &str, extra: Value| ServerUser {
            username: name.into(), credential: "k".into(), extra };
        let ok = vec![user("a", json!({"public_key": peer, "address": "10.66.0.8/32"}))];
        assert!(wireguard_endpoint(51820, &ok, privkey, 1280).is_ok());
        // Duplicate IP, duplicate public key.
        let users = vec![
            user("a", json!({"public_key": peer, "address": "10.66.0.8/32"})),
            user("b", json!({"public_key": privkey, "address": "10.66.0.8/32"}))];
        let e = wireguard_endpoint(51820, &users, privkey, 1280).unwrap_err();
        assert!(e.contains("duplicate peer IP"), "{e}");
        let users = vec![
            user("a", json!({"public_key": peer, "address": "10.66.0.8/32"})),
            user("b", json!({"public_key": peer, "address": "10.66.0.9/32"}))];
        let e = wireguard_endpoint(51820, &users, privkey, 1280).unwrap_err();
        assert!(e.contains("duplicate public_key"), "{e}");
        // Corrupt shapes: non-object extra, missing key, server IP,
        // out-of-subnet, non-/32.
        for extra in [json!([]), json!("x"), json!({"address": "10.66.0.8/32"}),
                      json!({"public_key": peer, "address": "10.66.0.1/32"}),
                      json!({"public_key": peer, "address": "10.67.0.8/32"}),
                      json!({"public_key": peer, "address": "10.66.0.8/24"}),
                      json!({"public_key": "short", "address": "10.66.0.8/32"})] {
            assert!(wireguard_endpoint(51820, &[user("a", extra)], privkey, 1280)
                .is_err());
        }
        // validate_server_config re-checks the emitted shape.
        let mut cfg = wireguard_endpoint(51820, &ok, privkey, 1280).unwrap();
        cfg["peers"] = json!([cfg["peers"][0].clone(), cfg["peers"][0].clone()]);
        assert!(validate_server_config("wireguard", &cfg).is_err());
        // Link validation: dns required, ::/0 rejected.
        assert!(validate_link("wireguard",
            "wireguard://k@h:51820?publickey=x&address=10.66.0.8%2F32&allowedips=0.0.0.0%2F0").is_err());
        assert!(validate_link("wireguard",
            "wireguard://k@h:51820?publickey=x&address=10.66.0.8%2F32&allowedips=0.0.0.0%2F0%2C%3A%3A%2F0&dns=1.1.1.1").is_err());
    }
    #[test]
    fn validation_rejects_garbage() {
        assert!(validate_link("vless", "vless://not-a-uuid@h:443").is_err());
        assert!(validate_link("trojan", "http://x").is_err());
        assert!(validate_server_config("vless", &json!({"type":"trojan","listen_port":443,"users":[]})).is_err());
    }

    #[test]
    fn sudoku_official_key_vector_and_split_derivation() {
        // Official -keygen example from SUDOKU-ASCII/sudoku README.
        let master_private =
            "709aab5f030c9b8c322811d5c6545497c2136ce1e43b574e231562303de8f108";
        assert_eq!(sudoku_master_public(master_private).unwrap(),
            "6e5c05c3f7f5d45fcd2f6a5a7f4700f94ff51db376c128c581849feb71ccc58b");
        // Official available/split keys satisfy r + k = x (mod L).
        for split in [
            "b1ec294d5dba60a800e1ef8c3423d5a176093f0d8c432e01bc24895d6828140aac81776fc0b44c3c08e418eb702b5e0a4c0a2dd458f8284d67f0d8d2d4bfdd0e",
            "89acb9663cfd3bd04adf0001cc7000a8eb312903088b33a847d7e5cf102f1d0ad4c1e755e1717114bee50777d9dd3204d7e142dedcb023a6db3d7c602cb9d40e",
        ] {
            let r = sudoku_scalar_from_wide(&hex::decode(&split[..64]).unwrap());
            let k = sudoku_scalar_from_wide(&hex::decode(&split[64..]).unwrap());
            assert_eq!(r + k, sudoku_master_scalar(master_private).unwrap());
        }
        // Fresh derivations are distinct and valid.
        let a = sudoku_derive_split_key(master_private).unwrap();
        let b = sudoku_derive_split_key(master_private).unwrap();
        assert_ne!(a, b);
        assert!(valid_sudoku_split_key(&a));
        assert_eq!(sudoku_user_hash(&a).unwrap().len(), 16);
    }

    #[test]
    fn sudoku_link_and_server_config_no_master_leak() {
        let (master_private, master_public) = sudoku_generate_master();
        let split = sudoku_derive_split_key(&master_private).unwrap();
        for mode in SUDOKU_HTTPMASK_MODES {
            let link = sudoku_link(&split, "example.org", 8447, "CZ | Sudoku", mode, true).unwrap();
            validate_link("sudoku", &link).unwrap();
            assert!(!link.contains(&master_private), "master private in link");
            assert!(!link.contains(&master_public), "master public in link");
            let payload: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(link.trim_start_matches("sudoku://")).unwrap()).unwrap();
            assert_eq!(payload["k"], split);
            assert_eq!(payload["h"], "example.org");
            assert_eq!(payload["p"], 8447);
            assert_eq!(payload["a"], "entropy");
            if mode == "legacy" { assert!(payload.get("hm").is_none()); }
            if mode == "off" { assert_eq!(payload["hd"], true); }
            assert_eq!(payload["x"], true, "packed downlink flag missing");
        }
        let users = vec![ServerUser { username: "alice".into(),
            credential: split.clone(), extra: json!({}) }];
        let cfg = sudoku_server_config(8447, &master_public, "ws", &users, "ctl", true).unwrap();
        assert_eq!(cfg["enable_pure_downlink"], false,
            "packed downlink must reach the sidecar config");
        let pure = sudoku_server_config(8447, &master_public, "ws", &users, "ctl", false).unwrap();
        assert_eq!(pure["enable_pure_downlink"], true);
        validate_server_config("sudoku", &cfg).unwrap();
        assert_eq!(cfg["key"], master_public);
        assert_eq!(cfg["users"][0]["alias"], "alice");
        assert_eq!(cfg["users"][0]["key"], sudoku_user_hash(&split).unwrap());
        let text = cfg.to_string();
        assert!(!text.contains(&split), "split key in server config");
        assert!(!text.contains(&master_private), "master private in server config");
        // Whitelist with a private key instead of hash is refused.
        let mut bad = cfg.clone();
        bad["users"][0]["key"] = json!(split);
        assert!(validate_server_config("sudoku", &bad).is_err());
        // No whitelist at all is refused (open server).
        let mut bad2 = cfg.clone();
        bad2.as_object_mut().unwrap().remove("users");
        assert!(validate_server_config("sudoku", &bad2).is_err());
        // Empty credential never becomes a link.
        assert!(sudoku_link("", "example.org", 8447, "x", "legacy", true).is_err());
        // Pure-downlink link carries no x flag (absent = pure).
        let pure_link = sudoku_link(&split, "example.org", 8447, "x", "legacy", false).unwrap();
        let pure_payload: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD.decode(pure_link.trim_start_matches("sudoku://")).unwrap()).unwrap();
        assert!(pure_payload.get("x").is_none());
    }

    #[test]
    fn dallas_hysteria2_mtproto_wireguard_link_vs_core() {
        // Hysteria2 UDP 27623: dial host IP, SNI = cert domain,
        // pin + obfs in link must equal core inbound exactly.
        let pin = "ab".repeat(32);
        let ctx = LinkCtx { host: "203.0.113.10", port: 27623,
            name: "Dallas | Hysteria2", wg_server_public: "",
            transport: "", security: "", path: "",
            sni: "panel.go.altare.global", insecure: true,
            pinned_ca256: &pin, mtu: 1280, keepalive: 25,
            dns: "1.1.1.1", up_mbps: 0, down_mbps: 0,
            obfs_password: "obfs-pw", wg_ws: false,
            reality_public_key: "", reality_short_id: "",
            xhttp_mode: "" };
        let link = client_link("hysteria2", "hy2pw", &json!({}), &ctx)
            .unwrap();
        for want in ["@203.0.113.10:27623/",
                     "sni=panel.go.altare.global",
                     "insecure=1", "alpn=h3",
                     "obfs=salamander&obfs-password=obfs-pw"] {
            assert!(link.contains(want), "missing {want}: {link}");
        }
        assert!(link.contains(&format!("pinnedCA256={pin}")), "{link}");
        let mut map = std::collections::HashMap::new();
        map.insert("proto_hysteria2_sni".into(),
                   "panel.go.altare.global".into());
        map.insert("proto_hysteria2_obfs_password".into(),
                   "obfs-pw".into());
        map.insert("proto_hysteria2_cert_path".into(),
                   "/opt/vireon/tls/cert.pem".into());
        map.insert("proto_hysteria2_key_path".into(),
                   "/opt/vireon/tls/key.pem".into());
        let ps = settings::protocol_settings(&map, "hysteria2");
        let users = vec![ServerUser { username: "a".into(),
            credential: "hy2pw".into(), extra: json!({}) }];
        let cfg = server_config_with_settings(
            "hysteria2", 27623, &users, "", Some(&ps)).unwrap();
        assert_eq!(cfg["listen_port"], 27623);
        assert_eq!(cfg["users"][0]["password"], "hy2pw");
        assert_eq!(cfg["tls"]["server_name"],
                   "panel.go.altare.global");
        assert_eq!(cfg["tls"]["alpn"][0], "h3");
        assert_eq!(cfg["tls"]["certificate_path"],
                   "/opt/vireon/tls/cert.pem");
        assert_eq!(cfg["obfs"]["password"], "obfs-pw");
        validate_server_config("hysteria2", &cfg).unwrap();
        // Gate stays: defaults off + unverified.
        let ps = settings::protocol_settings(
            &std::collections::HashMap::new(), "hysteria2");
        assert!(!ps.enabled && !ps.hysteria2_verified);
        // MTProto shared front 27629: link SNI == telemt
        // tls_domain, secret group matches, public port matches.
        let secret = "0123456789abcdef0123456789abcdef";
        let ctx = LinkCtx { host: "panel.go.altare.global",
            port: 27629, sni: "dl.google.com", ..ctx };
        let link = client_link("mtproto", secret, &json!({}), &ctx)
            .unwrap();
        assert!(link.contains(
            "server=panel.go.altare.global&port=27629"), "{link}");
        assert!(link.contains(&format!(
            "secret={}", mtproto_full_secret(secret, "dl.google.com"))),
            "{link}");
        let toml = crate::sponsor::telemt_config_toml(
            27629, secret, "dl.google.com",
            "panel.go.altare.global", &[], true);
        assert!(toml.contains("port = 27629"), "{toml}");
        assert!(toml.contains("public_port = 27629"), "{toml}");
        assert!(toml.contains(
            "public_host = \"panel.go.altare.global\""),
            "{toml}");
        assert!(toml.contains("tls_domain = \"dl.google.com\""),
            "{toml}");
        assert!(toml.contains(&format!("default = \"{secret}\"")),
            "{toml}");
        // WireGuard UDP 27635 (SS TCP shares the number): endpoint
        // host IP in link + .conf, endpoint listen_port matches.
        let extra = json!({"address": "10.66.0.8/32",
            "public_key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="});
        let ctx = LinkCtx { host: "203.0.113.10", port: 27635,
            wg_server_public:
                "c2VydmVycHVia2V5AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ..ctx };
        let link = client_link("wireguard", "cHJpdmF0ZWtleQ==",
            &extra, &ctx).unwrap();
        assert!(link.contains("@203.0.113.10:27635?"), "{link}");
        let conf = wireguard_client_config(
            "cHJpdmF0ZWtleQ==", &extra, &ctx);
        assert!(conf.contains("Endpoint = 203.0.113.10:27635"),
            "{conf}");
        let ep = wireguard_endpoint(27635, &[ServerUser {
            username: "a".into(), credential: "k".into(),
            extra: extra.clone() }],
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", 1280)
            .unwrap();
        assert_eq!(ep["listen_port"], 27635);
        assert_eq!(ep["peers"][0]["allowed_ips"][0], "10.66.0.8/32");
    }

    #[test]
    fn sudoku_defaults_off_and_unverified() {
        let map = std::collections::HashMap::new();
        let ps = settings::protocol_settings(&map, "sudoku");
        assert!(!ps.enabled, "sudoku must default off");
        assert!(!ps.sudoku_verified, "sudoku must default unverified");
        assert_eq!(ps.sudoku_httpmask_mode, "legacy");
        assert!(ps.sudoku_packed_downlink, "packed downlink defaults on");
        assert_eq!(service_for("sudoku"), Some("vireon-sudoku"));
    }
}
