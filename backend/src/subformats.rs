//! Clash (YAML) and sing-box (JSON) subscription formats, derived by
//! parsing the very client links the base64 subscription serves — one
//! source of truth, so the formats can never drift from the links.
//! Only protocols these clients terminate are emitted (vless, vmess,
//! trojan, shadowsocks incl. SS-WS plugin, Sudoku, and gated
//! Hysteria2 once verified — build_links withholds it before);
//! WireGuard/MTProto stay in the base64 subscription and on the page.
//! Hysteria2 fields (verified 2026-12-25 against Mihomo/sing-box
//! docs): Clash `type: hysteria2` + password/sni/skip-cert-verify/
//! obfs/obfs-password/up/down ("50 Mbps" strings) and `fingerprint`
//! = cert SHA256 hex pin; sing-box `type: hysteria2` +
//! password/up_mbps/down_mbps/obfs{type,password}/tls{server_name,
//! insecure,alpn:[h3]}. sing-box has NO cert-fingerprint pin field
//! (only SPKI `certificate_public_key_sha256`, a different value),
//! so pinnedCA256 is emitted only to Clash, never invented there.
//! Sudoku appears in Clash YAML (Mihomo) and sing-box JSON
//! (Hiddify/sing-box-extended `type: sudoku`, fields verified from
//! Hiddify docs 2026-12-23; Hiddify notes it was tested only
//! Hiddify-to-Hiddify, not against the original sidecar — the
//! verified gate covers that). It is NEVER in the base64 v2ray
//! subscription.

use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub struct Proxy {
    pub name: String,
    pub kind: String, // vless|vmess|trojan|ss
    pub server: String,
    pub port: i64,
    pub credential: String, // uuid or password
    pub method: String,     // ss cipher / vmess scy
    pub transport: String,  // tcp|ws|grpc|httpupgrade
    pub security: String,   // none|tls|reality
    pub sni: String,
    pub host: String,
    pub path: String,
    pub plugin: String, // ss v2ray-plugin options, raw
    pub reality_public_key: String,
    pub reality_short_id: String,
    /// Sudoku httpmask mode (legacy|stream|poll|ws|auto|off).
    pub sudoku_httpmask_mode: String,
    /// Sudoku packed downlink (link x:true): enable_pure_downlink
    /// must be false on client AND server, or download breaks.
    pub sudoku_packed_downlink: bool,
    /// Hysteria2: skip cert verification (link insecure=1).
    pub insecure: bool,
    /// Hysteria2 cert SHA256 pin (64 hex, link pinnedCA256).
    pub pinned_ca256: String,
    /// Hysteria2 salamander obfs password; empty = obfs off.
    pub obfs_password: String,
    /// Hysteria2 Brutal rates Mbps; 0 = unset (BBR).
    pub up_mbps: i64,
    pub down_mbps: i64,
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_params(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|p| !p.is_empty()).map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (k.to_string(), pct_decode(v))
    }).collect()
}

fn param<'a>(params: &'a [(String, String)], key: &str) -> &'a str {
    params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

/// Parse one client link. None for protocols clash/sing-box profiles
/// do not carry here (wireguard, mtproto).
pub fn parse_link(link: &str) -> Option<Proxy> {
    let (scheme, rest) = link.split_once("://")?;
    if scheme == "vmess" {
        let raw = B64.decode(rest.trim()).ok()?;
        let v: Value = serde_json::from_slice(&raw).ok()?;
        let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        return Some(Proxy {
            name: g("ps"), kind: "vmess".into(), server: g("add"),
            port: g("port").parse().ok()?, credential: g("id"),
            method: if g("scy").is_empty() { "aes-128-gcm".into() } else { g("scy") },
            transport: if g("net").is_empty() { "tcp".into() } else { g("net") },
            security: if g("tls") == "tls" { "tls".into() } else { "none".into() },
            sni: g("sni"), host: g("host"), path: g("path"), plugin: String::new(),
            reality_public_key: String::new(), reality_short_id: String::new(),
            sudoku_httpmask_mode: String::new(), sudoku_packed_downlink: false,
            insecure: false, pinned_ca256: String::new(),
            obfs_password: String::new(), up_mbps: 0, down_mbps: 0,
        });
    }
    if scheme == "sudoku" {
        // Official short link payload {n,h,p,k,a,e,m,hm?,hd?}.
        let raw = URL_SAFE_NO_PAD.decode(rest.trim()).ok()?;
        let v: Value = serde_json::from_slice(&raw).ok()?;
        let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mode = if v.get("hd").and_then(|x| x.as_bool()) == Some(true) {
            "off".to_string()
        } else if g("hm").is_empty() { "legacy".to_string() } else { g("hm") };
        if g("h").is_empty() || g("k").len() != 128 { return None; }
        return Some(Proxy {
            name: g("n"), kind: "sudoku".into(), server: g("h"),
            port: v.get("p").and_then(|x| x.as_i64())?,
            credential: g("k"), method: "chacha20-poly1305".into(),
            transport: "tcp".into(), security: "none".into(),
            sni: String::new(), host: String::new(), path: String::new(),
            plugin: String::new(), reality_public_key: String::new(),
            reality_short_id: String::new(), sudoku_httpmask_mode: mode,
            sudoku_packed_downlink:
                v.get("x").and_then(|x| x.as_bool()) == Some(true),
            insecure: false, pinned_ca256: String::new(),
            obfs_password: String::new(), up_mbps: 0, down_mbps: 0,
        });
    }
    if !matches!(scheme, "vless" | "trojan" | "ss" | "hysteria2") { return None; }
    let (before_frag, frag) = rest.split_once('#').unwrap_or((rest, ""));
    let name = pct_decode(frag);
    let (authority, query) = before_frag.split_once('?').unwrap_or((before_frag, ""));
    let authority = authority.trim_end_matches('/');
    let (userinfo, hostport) = authority.rsplit_once('@')?;
    let (server, port_s) = hostport.rsplit_once(':')?;
    let params = query_params(query);
    let mut p = Proxy {
        name, kind: scheme.to_string(), server: server.trim_matches(['[', ']']).to_string(),
        port: port_s.parse().ok()?, credential: pct_decode(userinfo),
        method: String::new(),
        transport: param(&params, "type").to_string(),
        security: param(&params, "security").to_string(),
        sni: param(&params, "sni").to_string(),
        host: param(&params, "host").to_string(),
        path: { let p = param(&params, "path");
            if p.is_empty() { param(&params, "serviceName").to_string() } else { p.to_string() } },
        plugin: param(&params, "plugin").to_string(),
        reality_public_key: param(&params, "pbk").to_string(),
        reality_short_id: param(&params, "sid").to_string(),
        sudoku_httpmask_mode: String::new(), sudoku_packed_downlink: false,
        insecure: matches!(param(&params, "insecure"), "1" | "true"),
        pinned_ca256: param(&params, "pinnedCA256").to_string(),
        obfs_password: if param(&params, "obfs") == "salamander" {
            param(&params, "obfs-password").to_string()
        } else { String::new() },
        up_mbps: param(&params, "upmbps").parse().unwrap_or(0),
        down_mbps: param(&params, "downmbps").parse().unwrap_or(0),
    };
    if scheme == "hysteria2" {
        p.transport = "udp".into();
        p.security = "tls".into();
    }
    if p.transport.is_empty() { p.transport = "tcp".into(); }
    if p.security.is_empty() { p.security = "none".into(); }
    if scheme == "ss" {
        let decoded = URL_SAFE_NO_PAD.decode(userinfo)
            .or_else(|_| B64.decode(userinfo)).ok()?;
        let text = String::from_utf8(decoded).ok()?;
        let (method, password) = text.split_once(':')?;
        p.method = method.to_string();
        p.credential = password.to_string();
        if !p.plugin.is_empty() {
            // v2ray-plugin;mode=websocket;host=X;path=Y;mux=0[;tls]
            p.transport = "ws".into();
            for opt in p.plugin.split(';').skip(1) {
                if let Some((k, v)) = opt.split_once('=') {
                    let v = v.replace("\\;", ";").replace("\\=", "=").replace("\\\\", "\\");
                    match k { "host" => p.host = v, "path" => p.path = v, _ => {} }
                } else if opt == "tls" {
                    p.security = "tls".into();
                    if p.sni.is_empty() { p.sni = p.host.clone(); }
                }
            }
        }
    }
    Some(p)
}

pub fn parse_links(links: &[(String, String)]) -> Vec<Proxy> {
    let mut out: Vec<Proxy> = links.iter().filter_map(|(_, l)| parse_link(l)).collect();
    // Clash/sing-box key proxies by name; de-duplicate with suffixes.
    let mut seen = std::collections::HashMap::new();
    for p in &mut out {
        let n = seen.entry(p.name.clone()).or_insert(0);
        *n += 1;
        if *n > 1 { p.name = format!("{} {}", p.name, n); }
    }
    out
}

fn yaml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Clash/Mihomo profile. Subscription-Userinfo header is what Clash
/// clients read for remaining volume/time, same as base64 clients.
pub fn clash_yaml(proxies: &[Proxy]) -> String {
    // xhttp is not a Mihomo transport; emitting it as plain tcp
    // would hand the client a dead config. It stays in the base64
    // subscription for v2rayNG/Xray clients.
    let proxies: Vec<&Proxy> = proxies.iter().filter(|p| p.transport != "xhttp").collect();
    // unified-delay: mihomo probes twice and counts the second, so
    // the displayed delay excludes first-connection handshake cost
    // (Sudoku's X25519 handshake + httpmask made its number look
    // ~seconds while steady-state latency was far lower).
    let mut out = String::from("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nunified-delay: true\nproxies:\n");
    for p in &proxies {
        // SS core inbound is network=tcp only (its UDP side is
        // the WireGuard port); advertising udp:true makes Clash
        // send UDP relay to a socket that is not Shadowsocks.
        out.push_str(&format!("  - name: {}\n    type: {}\n    server: {}\n    port: {}\n    udp: {}\n",
            yaml_str(&p.name), p.kind, yaml_str(&p.server), p.port,
            p.kind != "ss"));
        match p.kind.as_str() {
            "vless" => out.push_str(&format!("    uuid: {}\n", yaml_str(&p.credential))),
            "vmess" => out.push_str(&format!(
                "    uuid: {}\n    alterId: 0\n    cipher: {}\n",
                yaml_str(&p.credential), yaml_str(&p.method))),
            "trojan" => out.push_str(&format!("    password: {}\n", yaml_str(&p.credential))),
            "ss" => {
                out.push_str(&format!("    cipher: {}\n    password: {}\n",
                    yaml_str(&p.method), yaml_str(&p.credential)));
                if !p.plugin.is_empty() {
                    out.push_str(&format!(
                        "    plugin: v2ray-plugin\n    plugin-opts:\n      mode: websocket\n      host: {}\n      path: {}\n      mux: false\n      tls: {}\n",
                        yaml_str(&p.host), yaml_str(if p.path.is_empty() { "/" } else { &p.path }),
                        p.security == "tls"));
                }
            }
            "sudoku" => {
                // Mihomo Sudoku outbound; fields must match the
                // sidecar server config exactly (table/padding/aead).
                // Mihomo fields (clash.md Sudoku): httpmask is a
                // nested object {disable, mode}, not flat keys.
                out.push_str(&format!(
                    "    key: {}\n    aead-method: {}\n    table-type: prefer_entropy\n    padding-min: 5\n    padding-max: 15\n    enable-pure-downlink: {}\n    httpmask:\n      disable: {}\n      mode: {}\n",
                    yaml_str(&p.credential), yaml_str(&p.method),
                    !p.sudoku_packed_downlink,
                    p.sudoku_httpmask_mode == "off",
                    yaml_str(if p.sudoku_httpmask_mode == "off" { "legacy" }
                             else { &p.sudoku_httpmask_mode })));
            }
            "hysteria2" => {
                out.push_str(&format!("    password: {}\n", yaml_str(&p.credential)));
                if !p.sni.is_empty() {
                    out.push_str(&format!("    sni: {}\n", yaml_str(&p.sni)));
                }
                out.push_str(&format!(
                    "    skip-cert-verify: {}\n    alpn:\n      - h3\n",
                    p.insecure));
                if crate::settings::normalize_pinned_ca256(&p.pinned_ca256).is_some() {
                    out.push_str(&format!("    fingerprint: {}\n",
                        yaml_str(&p.pinned_ca256.to_ascii_lowercase())));
                }
                if !p.obfs_password.is_empty() {
                    out.push_str(&format!(
                        "    obfs: salamander\n    obfs-password: {}\n",
                        yaml_str(&p.obfs_password)));
                }
                if p.up_mbps > 0 {
                    out.push_str(&format!("    up: \"{} Mbps\"\n", p.up_mbps));
                }
                if p.down_mbps > 0 {
                    out.push_str(&format!("    down: \"{} Mbps\"\n", p.down_mbps));
                }
            }
            _ => {}
        }
        if p.kind != "ss" && p.kind != "sudoku" && p.kind != "hysteria2" {
            if p.security == "tls" || p.security == "reality" {
                out.push_str("    tls: true\n");
                let sni = if p.sni.is_empty() { &p.server } else { &p.sni };
                out.push_str(&format!("    servername: {}\n    client-fingerprint: chrome\n", yaml_str(sni)));
                // Iran/DPI: pin ALPN per transport like the links
                // (h2 for grpc, http/1.1 for ws/httpupgrade).
                let alpn = match p.transport.as_str() {
                    "grpc" => Some("h2"),
                    "ws" | "httpupgrade" => Some("http/1.1"),
                    _ => None,
                };
                if let Some(a) = alpn {
                    out.push_str(&format!("    alpn:\n      - {}\n", yaml_str(a)));
                }
            }
            if p.transport == "ws" || p.transport == "httpupgrade" {
                out.push_str(&format!(
                    "    network: ws\n    ws-opts:\n      path: {}\n      headers:\n        Host: {}\n{}",
                    yaml_str(if p.path.is_empty() { "/" } else { &p.path }),
                    yaml_str(if p.host.is_empty() { &p.server } else { &p.host }),
                    if p.transport == "httpupgrade" {
                        "      v2ray-http-upgrade: true\n"
                    } else { "" }));
            } else if p.transport == "grpc" {
                out.push_str(&format!(
                    "    network: grpc\n    grpc-opts:\n      grpc-service-name: {}\n",
                    yaml_str(p.path.trim_start_matches('/'))));
            }
        }
    }
    let names: Vec<String> = proxies.iter().map(|p| yaml_str(&p.name)).collect();
    out.push_str(&format!(
        "proxy-groups:\n  - name: \"AZARAKHSH\"\n    type: select\n    proxies: [{}]\nrules:\n  - MATCH,AZARAKHSH\n",
        names.join(", ")));
    out
}

/// One sing-box client outbound for a proxy (shared by the sing-box
/// subscription profile and the panel speed test, so the test runs
/// exactly the config a client would import).
pub fn singbox_outbound(p: &Proxy) -> Value {
        let mut o = json!({"tag": p.name, "server": p.server, "server_port": p.port});
        match p.kind.as_str() {
            "vless" => { o["type"] = json!("vless"); o["uuid"] = json!(p.credential); }
            "vmess" => {
                o["type"] = json!("vmess"); o["uuid"] = json!(p.credential);
                o["security"] = json!(p.method); o["alter_id"] = json!(0);
            }
            "trojan" => { o["type"] = json!("trojan"); o["password"] = json!(p.credential); }
            "ss" => {
                o["type"] = json!("shadowsocks"); o["method"] = json!(p.method);
                o["password"] = json!(p.credential);
                o["network"] = json!("tcp");
                if !p.plugin.is_empty() {
                    o["plugin"] = json!("v2ray-plugin");
                    o["plugin_opts"] = json!(format!("mode=websocket;host={};path={};mux=0{}",
                        p.host, if p.path.is_empty() { "/" } else { &p.path },
                        if p.security == "tls" { ";tls" } else { "" }));
                }
            }
            "sudoku" => {
                // sing-box-extended/Hiddify outbound (docs verified
                // 2026-12-23): key/aead_method/table_type/padding_*/
                // enable_pure_downlink + http_mask{enabled,mode}.
                // Without http_mask the mask defaults on (legacy);
                // explicit enabled:false turns it off.
                o["type"] = json!("sudoku");
                o["key"] = json!(p.credential);
                o["aead_method"] = json!(p.method);
                o["table_type"] = json!("prefer_entropy");
                o["padding_min"] = json!(5);
                o["padding_max"] = json!(15);
                o["enable_pure_downlink"] = json!(!p.sudoku_packed_downlink);
                o["http_mask"] = if p.sudoku_httpmask_mode == "off" {
                    json!({"enabled": false})
                } else {
                    json!({"enabled": true, "mode": p.sudoku_httpmask_mode})
                };
            }
            "hysteria2" => {
                o["type"] = json!("hysteria2");
                o["password"] = json!(p.credential);
                if p.up_mbps > 0 { o["up_mbps"] = json!(p.up_mbps); }
                if p.down_mbps > 0 { o["down_mbps"] = json!(p.down_mbps); }
                if !p.obfs_password.is_empty() {
                    o["obfs"] = json!({"type": "salamander",
                        "password": p.obfs_password});
                }
                o["tls"] = json!({"enabled": true,
                    "server_name": if p.sni.is_empty() { &p.server } else { &p.sni },
                    "insecure": p.insecure, "alpn": ["h3"]});
            }
            _ => { o["type"] = json!(p.kind); }
        }
        if p.kind != "ss" && p.kind != "sudoku" && p.kind != "hysteria2" {
            if p.security == "tls" || p.security == "reality" {
                let mut tls = json!({"enabled": true,
                    "server_name": if p.sni.is_empty() { &p.server } else { &p.sni },
                    "utls": {"enabled": true, "fingerprint": "chrome"}});
                // Pin ALPN per transport (Iran/DPI), same as links.
                match p.transport.as_str() {
                    "grpc" => tls["alpn"] = json!(["h2"]),
                    "ws" | "httpupgrade" => tls["alpn"] = json!(["http/1.1"]),
                    _ => {}
                }
                o["tls"] = tls;
                if p.security == "reality" && !p.reality_public_key.is_empty() {
                    o["tls"]["reality"] = json!({"enabled": true,
                        "public_key": p.reality_public_key,
                        "short_id": p.reality_short_id});
                }
            }
            match p.transport.as_str() {
                "ws" => o["transport"] = json!({"type": "ws",
                    "path": if p.path.is_empty() { "/" } else { &p.path },
                    "headers": {"Host": if p.host.is_empty() { &p.server } else { &p.host }}}),
                "grpc" => o["transport"] = json!({"type": "grpc",
                    "service_name": p.path.trim_start_matches('/')}),
                "httpupgrade" => o["transport"] = json!({"type": "httpupgrade",
                    "path": if p.path.is_empty() { "/" } else { &p.path },
                    "host": if p.host.is_empty() { &p.server } else { &p.host }}),
                _ => {}
            }
        }
        o
}

/// sing-box remote profile (client config with selector outbound).
pub fn singbox_json(proxies: &[Proxy]) -> Value {
    let usable: Vec<&Proxy> = proxies.iter()
        .filter(|p| matches!(p.kind.as_str(),
                "vless" | "vmess" | "trojan" | "ss" | "sudoku" | "hysteria2")
            && p.transport != "xhttp")
        .collect();
    let mut outbounds: Vec<Value> = vec![json!({
        "type": "selector", "tag": "AZARAKHSH",
        "outbounds": usable.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
        "default": usable.first().map(|p| p.name.clone()).unwrap_or_default(),
    })];
    for p in proxies {
        if !matches!(p.kind.as_str(),
            "vless" | "vmess" | "trojan" | "ss" | "sudoku" | "hysteria2") { continue; }
        // sing-box has no xhttp transport; a tcp-shaped entry
        // would be a dead config. xhttp stays in base64/clash-less
        // clients (v2rayNG/Xray).
        if p.transport == "xhttp" { continue; }
        outbounds.push(singbox_outbound(p));
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    json!({
        "log": {"level": "info"},
        "dns": {"servers": [{"tag": "dns-remote", "address": "https://1.1.1.1/dns-query",
                             "detour": "AZARAKHSH"}],
                "final": "dns-remote"},
        "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"],
                      "auto_route": true, "strict_route": true}],
        "outbounds": outbounds,
        "route": {"final": "AZARAKHSH", "auto_detect_interface": true},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<(String, String)> {
        vec![
            ("vless".into(), "vless://11111111-2222-3333-4444-555555555555@panel.example.com:443?encryption=none&security=tls&type=ws&sni=panel.example.com&fp=chrome&alpn=http%2F1.1&host=panel.example.com&path=%2Fvireon-vless#CZ%20%7C%20VLESS".into()),
            ("trojan".into(), "trojan://p%40ss@panel.example.com:443?security=tls&type=ws&sni=panel.example.com&host=panel.example.com&path=%2Fvireon-trojan#CZ%20%7C%20Trojan".into()),
            ("shadowsocks".into(), format!("ss://{}@203.0.113.10:25404#CZ%20%7C%20Shadowsocks",
                URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:secretpw"))),
            ("shadowsocks".into(), format!("ss://{}@panel.example.com:443/?plugin={}#CZ%20%7C%20Shadowsocks%20WS",
                URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:secretpw"),
                "v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dpanel.example.com%3Bpath%3D%2Fvireon-ss%3Btls")),
            ("wireguard".into(), "wireguard://key@203.0.113.10:25235#WG".into()),
        ]
    }

    #[test]
    fn parses_links_and_skips_wg() {
        let ps = parse_links(&sample());
        assert_eq!(ps.len(), 4);
        assert_eq!(ps[0].kind, "vless");
        assert_eq!(ps[0].path, "/vireon-vless");
        assert_eq!(ps[1].credential, "p@ss");
        assert_eq!(ps[2].method, "chacha20-ietf-poly1305");
        assert_eq!(ps[3].transport, "ws");
        assert_eq!(ps[3].security, "tls");
        assert_eq!(ps[3].host, "panel.example.com");
    }

    #[test]
    fn sudoku_in_clash_and_singbox_with_verified_fields() {
        let key = "ab".repeat(64);
        let payload = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"n":"S1","h":"example.com","p":8447,"k":"{key}","a":"entropy","e":"chacha20-poly1305","m":1080,"x":true}}"#));
        let ps = parse_links(&[("sudoku".into(), format!("sudoku://{payload}"))]);
        assert_eq!(ps.len(), 1);
        let yaml = clash_yaml(&ps);
        for needle in ["type: sudoku", "aead-method:", "table-type: prefer_entropy",
                       "enable-pure-downlink: false",
                       "httpmask:", "disable: false", "mode: \"legacy\""] {
            assert!(yaml.contains(needle), "clash sudoku missing {needle}:\n{yaml}");
        }
        assert!(!yaml.contains("http-mask"), "flat http-mask keys are wrong:\n{yaml}");
        let cfg = singbox_json(&ps);
        let ob = &cfg["outbounds"][1];
        assert_eq!(ob["type"], "sudoku");
        assert_eq!(ob["key"], key);
        assert_eq!(ob["aead_method"], "chacha20-poly1305");
        assert_eq!(ob["table_type"], "prefer_entropy");
        assert_eq!(ob["http_mask"]["enabled"], true);
        assert_eq!(ob["http_mask"]["mode"], "legacy");
        assert_eq!(ob["enable_pure_downlink"], false,
            "packed downlink (x:true) must reach sing-box outbound");
    }

    #[test]
    fn hysteria2_in_clash_and_singbox_with_verified_fields() {
        let pin = "ab".repeat(32);
        let link = format!(
            "hysteria2://pw123@example.org:8445/?sni=example.org&insecure=1&alpn=h3&pinnedCA256={pin}&upmbps=50&downmbps=100&obfs=salamander&obfs-password=obfspw#HY2");
        let ps = parse_links(&[("hysteria2".into(), link)]);
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].kind, "hysteria2");
        assert!(ps[0].insecure && ps[0].up_mbps == 50 && ps[0].down_mbps == 100);
        let yaml = clash_yaml(&ps);
        for needle in ["type: hysteria2", "password: \"pw123\"",
                       "sni: \"example.org\"", "skip-cert-verify: true",
                       "obfs: salamander", "obfs-password: \"obfspw\"",
                       "up: \"50 Mbps\"", "down: \"100 Mbps\""] {
            assert!(yaml.contains(needle), "clash hy2 missing {needle}:\n{yaml}");
        }
        assert!(yaml.contains(&format!("fingerprint: \"{pin}\"")), "{yaml}");
        let cfg = singbox_json(&ps);
        let ob = &cfg["outbounds"][1];
        assert_eq!(ob["type"], "hysteria2");
        assert_eq!(ob["password"], "pw123");
        assert_eq!(ob["up_mbps"], 50);
        assert_eq!(ob["down_mbps"], 100);
        assert_eq!(ob["obfs"]["type"], "salamander");
        assert_eq!(ob["obfs"]["password"], "obfspw");
        assert_eq!(ob["tls"]["server_name"], "example.org");
        assert_eq!(ob["tls"]["insecure"], true);
        assert_eq!(ob["tls"]["alpn"][0], "h3");
        assert!(!cfg.to_string().contains(&pin), "{cfg}");
        assert!(ob["tls"].get("certificate_public_key_sha256").is_none());
        let ps = parse_links(&[("hysteria2".into(),
            "hysteria2://pw@example.org:8445/?insecure=0#HY2".into())]);
        let yaml = clash_yaml(&ps);
        assert!(!yaml.contains("obfs") && !yaml.contains("Mbps"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: false"), "{yaml}");
        let ob = singbox_json(&ps)["outbounds"][1].clone();
        assert!(ob.get("up_mbps").is_none() && ob.get("obfs").is_none(), "{ob}");
    }

    #[test]
    fn clash_and_singbox_carry_all_proxies() {
        let ps = parse_links(&sample());
        let yaml = clash_yaml(&ps);
        for needle in ["type: vless", "type: trojan", "type: ss", "plugin: v2ray-plugin",
                       "network: ws", "MATCH,AZARAKHSH"] {
            assert!(yaml.contains(needle), "clash missing {needle}:\n{yaml}");
        }
        let cfg = singbox_json(&ps);
        let obs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(obs.len(), 6); // selector + 4 + direct
        assert_eq!(obs[1]["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(obs[4]["plugin"], "v2ray-plugin");
    }
}
