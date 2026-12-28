//! Speed test (تست سرعت): real measurements from the server itself.
//!
//! Pressing "test" in the panel runs, sequentially:
//!   1. a direct egress baseline (plain HTTP download from the panel
//!      host), and
//!   2. one test per enabled config: a temporary sing-box client is
//!      spawned with that config as its only outbound (mixed inbound
//!      on loopback), then latency (time to first byte of a small
//!      download) and download throughput (bytes/time of a larger
//!      download, capped) are measured through it via SOCKS5.
//!
//! Honesty rules: no number is invented. WireGuard throughput is not
//! measured (testing with a real user's peer key from the server
//! would steal that user's endpoint mapping and drop their session);
//! MTProto throughput needs a Telegram client, so only a TCP-connect
//! latency is reported; SS-over-WS needs the v2ray-plugin binary next
//! to sing-box. Unsupported cases say so with a `note_code` the UI
//! translates. If the public endpoint is unreachable from the server
//! itself (hairpin/NAT), the loopback inbound is tried and the result
//! is labelled `endpoint_kind: "loopback"` — never silently swapped.
//!
//! This measures the server side only. The path from a phone in Iran
//! to the server is not included and the UI says so.
//!
//! Env knobs: VIREON_SINGBOX_BIN, VIREON_V2RAY_PLUGIN,
//! VIREON_SPEEDTEST_HOST (default speed.cloudflare.com),
//! VIREON_SPEEDTEST_COOLDOWN_SECS (default 20).
use crate::{audit, auth::AdminCtx, geo, inbounds, secrets, servers, settings,
            subformats, ApiError, ApiResult, AppState};
use axum::{extract::State, http::StatusCode, Extension, Json};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::{path::PathBuf, sync::Arc, time::{Duration, Instant}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::Mutex};

const LATENCY_BYTES: u64 = 1_000;
const DOWNLOAD_BYTES: u64 = 25_000_000;
const DOWNLOAD_MAX: Duration = Duration::from_secs(6);
const TARGET_TIMEOUT: Duration = Duration::from_secs(25);
const JOB_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone, Default)]
pub struct SpeedState {
    inner: Arc<Mutex<Job>>,
}

#[derive(Clone, Default)]
struct Job {
    running: bool,
    started_at: i64,
    finished_at: i64,
    tested_with: String,
    baseline: Option<Value>,
    items: Vec<Value>,
    error: Option<String>,
}

impl Job {
    fn to_json(&self) -> Value {
        json!({
            "running": self.running,
            "started_at": if self.started_at > 0 { json!(self.started_at) } else { Value::Null },
            "finished_at": if self.finished_at > 0 { json!(self.finished_at) } else { Value::Null },
            "tested_with": if self.tested_with.is_empty() { Value::Null } else { json!(self.tested_with) },
            "baseline": self.baseline,
            "items": self.items,
            "error": self.error,
            "cooldown_seconds": cooldown_secs(),
        })
    }
}

fn cooldown_secs() -> i64 {
    std::env::var("VIREON_SPEEDTEST_COOLDOWN_SECS").ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|v| v.clamp(0, 3600)).unwrap_or(20)
}

fn speedtest_host() -> String {
    let h = std::env::var("VIREON_SPEEDTEST_HOST").unwrap_or_default();
    let h = h.trim().to_string();
    if !h.is_empty() && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) {
        h
    } else {
        "speed.cloudflare.com".to_string()
    }
}

/// Mbps from measured bytes over measured seconds (pure, tested).
pub fn mbps(bytes: u64, secs: f64) -> f64 {
    if secs <= 0.0 || bytes == 0 { return 0.0; }
    ((bytes as f64 * 8.0 / secs / 1_000_000.0) * 100.0).round() / 100.0
}

fn round1(v: f64) -> f64 { (v * 10.0).round() / 10.0 }

/// Find a helper binary: explicit env path, then PATH, then common
/// install locations and siblings of the panel executable. Returns
/// the path to execute; never a shell string.
fn find_binary(env_key: &str, name: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_key) {
        let p = PathBuf::from(p.trim());
        if is_executable(&p) { return Some(p); }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let p = PathBuf::from(dir).join(name);
            if is_executable(&p) { return Some(p); }
        }
    }
    let mut candidates = vec![
        PathBuf::from("/usr/local/bin").join(name),
        PathBuf::from("/usr/bin").join(name),
        PathBuf::from("/opt/vireon").join(name),
        PathBuf::from("/opt/vireon/core").join(name),
        PathBuf::from("/etc/vireon").join(name),
    ];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(name));
            candidates.push(dir.join("core").join(name));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join(name));
                candidates.push(parent.join("core").join(name));
            }
        }
    }
    candidates.into_iter().find(|p| is_executable(p))
}

fn is_executable(p: &PathBuf) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    { p.is_file() }
}

// ---------------------------------------------------------------------
// Measurement primitives (real sockets, hard deadlines)
// ---------------------------------------------------------------------

struct Download {
    body_bytes: u64,
    /// Seconds from first body byte to last byte read.
    transfer_secs: f64,
    /// Milliseconds from request start to first response byte.
    ttfb_ms: f64,
}

/// One plain-HTTP/1.0 download over an already-connected stream.
/// HTTP/1.0 keeps the body close-delimited (no chunked decoding to
/// miscount). Stops at `max_dur` or `cap` body bytes, whichever first.
async fn http_download<S>(mut stream: S, host: &str, bytes: u64,
    max_dur: Duration, cap: u64) -> Result<Download, String>
where S: AsyncReadExt + AsyncWriteExt + Unpin {
    let start = Instant::now();
    let req = format!(
        "GET /__down?bytes={bytes} HTTP/1.0\r\nHost: {host}\r\n\
         User-Agent: AZARAKHSH-SpeedTest\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(req.as_bytes()))
        .await.map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write failed: {e}"))?;
    let deadline = start + max_dur + Duration::from_secs(5);
    let mut buf = vec![0u8; 64 * 1024];
    let mut header = Vec::new();
    let mut header_done = false;
    let mut body_bytes: u64 = 0;
    let mut first_byte: Option<Instant> = None;
    let mut first_body: Option<Instant> = None;
    loop {
        if body_bytes >= cap { break; }
        let remaining = deadline.checked_duration_since(Instant::now())
            .ok_or_else(|| "download timeout".to_string())?;
        // Throughput window: once body starts, cap the transfer time.
        let wait = match first_body {
            Some(t) => {
                let left = (t + max_dur).checked_duration_since(Instant::now());
                match left { Some(d) => d.min(remaining), None => break }
            }
            None => remaining,
        };
        let n = match tokio::time::timeout(wait, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                if body_bytes > 0 { break; }
                return Err(format!("read failed: {e}"));
            }
            Err(_) => {
                if body_bytes > 0 { break; }
                return Err("read timeout".to_string());
            }
        };
        let now_i = Instant::now();
        if first_byte.is_none() { first_byte = Some(now_i); }
        if !header_done {
            header.extend_from_slice(&buf[..n]);
            if let Some(pos) = find_subslice(&header, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&header[..pos]).to_string();
                let status: u32 = head.split_whitespace().nth(1)
                    .and_then(|s| s.parse().ok()).unwrap_or(0);
                if status != 200 {
                    return Err(format!("speedtest host returned HTTP {status}"));
                }
                header_done = true;
                let rest = header.len() - (pos + 4);
                if rest > 0 {
                    body_bytes += rest as u64;
                    first_body = Some(now_i);
                }
                header.clear();
                header.shrink_to_fit();
            } else if header.len() > 64 * 1024 {
                return Err("response headers too large".to_string());
            }
        } else {
            if first_body.is_none() { first_body = Some(now_i); }
            body_bytes += n as u64;
        }
    }
    if !header_done { return Err("no HTTP response".to_string()); }
    if body_bytes == 0 { return Err("empty download body".to_string()); }
    let transfer_secs = first_body
        .map(|t| Instant::now().duration_since(t).as_secs_f64())
        .unwrap_or(0.0)
        // A sub-50ms transfer is timer noise; floor it so a tiny
        // completed download cannot claim an absurd rate. The byte
        // count is reported alongside, so the math stays checkable.
        .max(0.05);
    Ok(Download {
        body_bytes,
        transfer_secs,
        ttfb_ms: first_byte.map(|t| t.duration_since(start).as_secs_f64() * 1000.0)
            .unwrap_or(0.0),
    })
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// SOCKS5 connect (no-auth, domain address) to host:80 through the
/// temporary sing-box mixed inbound.
async fn socks5_connect(proxy_port: u16, host: &str)
    -> Result<tokio::net::TcpStream, String>
{
    let mut s = tokio::time::timeout(Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", proxy_port)))
        .await.map_err(|_| "local client connect timeout".to_string())?
        .map_err(|e| format!("local client connect failed: {e}"))?;
    let io = async {
        s.write_all(&[0x05, 0x01, 0x00]).await.map_err(|e| e.to_string())?;
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.map_err(|e| e.to_string())?;
        if greet != [0x05, 0x00] { return Err("socks5 greeting rejected".to_string()); }
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await.map_err(|e| e.to_string())?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await.map_err(|e| e.to_string())?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(format!("socks5 connect rejected (code {})", head[1]));
        }
        let skip = match head[3] {
            0x01 => 4 + 2,
            0x03 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await.map_err(|e| e.to_string())?;
                len[0] as usize + 2
            }
            0x04 => 16 + 2,
            _ => return Err("socks5 bad address type".to_string()),
        };
        let mut rest = vec![0u8; skip];
        s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    };
    tokio::time::timeout(Duration::from_secs(10), io).await
        .map_err(|_| "socks5 handshake timeout".to_string())??;
    Ok(s)
}

async fn direct_download(host: &str, bytes: u64, max_dur: Duration)
    -> Result<Download, String>
{
    let stream = tokio::time::timeout(Duration::from_secs(5),
        tokio::net::TcpStream::connect((host, 80)))
        .await.map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect failed: {e}"))?;
    http_download(stream, host, bytes, max_dur, bytes.max(1)).await
}

// ---------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------

struct Target {
    name: String,
    protocol: String,
    transport: String,
    /// Public-endpoint proxy (what a phone dials).
    public: Option<subformats::Proxy>,
    /// Loopback-inbound variant, tried only if public fails from here.
    loopback: Option<subformats::Proxy>,
    /// Pre-decided result for protocols we do not throughput-test.
    fixed: Option<Value>,
    /// Tested user has a download speed limit: result may be capped.
    speed_limited: bool,
}

fn pending_item(t: &Target) -> Value {
    if let Some(f) = &t.fixed { return f.clone(); }
    json!({"name": t.name, "protocol": t.protocol, "transport": t.transport,
        "status": "pending", "latency_ms": null, "download_mbps": null,
        "bytes": null, "duration_ms": null, "endpoint": null,
        "endpoint_kind": null, "test_type": "through_config",
        "error": null, "note_code": null})
}

struct Cred { username: String, credential: String, extra: Value, down_kbps: i64 }

async fn first_cred(pool: &SqlitePool, protocol: &str) -> Option<Cred> {
    let row = sqlx::query(
        "SELECT u.username AS username, u.speed_limit_down_kbps AS down_kbps, \
         up.credential AS credential, up.extra_json AS extra_json \
         FROM user_protocols up JOIN users u ON u.id = up.user_id \
         WHERE up.protocol = ? AND up.enabled = 1 AND u.enabled = 1 \
         ORDER BY u.id LIMIT 1")
        .bind(protocol).fetch_optional(pool).await.ok()??;
    let credential = secrets::decrypt_secret(&row.get::<String, _>("credential")).ok()?;
    Some(Cred {
        username: row.get("username"),
        credential,
        extra: serde_json::from_str(&row.get::<String, _>("extra_json"))
            .unwrap_or(json!({})),
        down_kbps: row.get("down_kbps"),
    })
}

async fn build_targets(pool: &SqlitePool) -> (Vec<Target>, String) {
    let map = settings::get_all(pool).await;
    let front = inbounds::effective_front_domain_from_map(&map);
    let global_host = map.get("host").cloned().unwrap_or_else(|| "example.com".into());
    let geo = geo::from_map(&map);
    let mut targets = Vec::new();
    let mut tested_with = String::new();

    for ib in inbounds::list_inbounds(pool).await.iter().filter(|i| i.enabled) {
        let base = geo::config_name(&geo, &ib.protocol);
        let name = if ib.name.is_empty() || ib.name == ib.protocol { base }
            else { format!("{base} {}", ib.name) };
        let cred = first_cred(pool, &ib.protocol).await;
        let Some(cred) = cred else {
            targets.push(Target { name: name.clone(), protocol: ib.protocol.clone(),
                transport: ib.transport.clone(), public: None, loopback: None,
                speed_limited: false,
                fixed: Some(json!({"name": name, "protocol": ib.protocol,
                    "transport": ib.transport, "status": "error",
                    "latency_ms": null, "download_mbps": null, "bytes": null,
                    "duration_ms": null, "endpoint": null, "endpoint_kind": null,
                    "test_type": "through_config",
                    "error": "no enabled user with this protocol",
                    "note_code": "no_user"})) });
            continue;
        };
        if tested_with.is_empty() { tested_with = cred.username.clone(); }
        let method = if ib.protocol == "shadowsocks" {
            cred.extra.get("method").and_then(|v| v.as_str())
                .unwrap_or(crate::protocols::SS_METHOD).to_string()
        } else if ib.protocol == "vmess" { "aes-128-gcm".to_string() }
        else { String::new() };
        // Effective front (env or entry_domain) wins for
        // server/SNI/Host on domain inbounds, same as
        // subscription links (stored row may predate it).
        let front_ib = inbounds::is_domain_inbound(ib) && !front.is_empty();
        let public_host = if front_ib { front.clone() } else {
            inbounds::public_host(ib, &global_host).to_string() };
        // Domain inbounds always dial the front port
        // (VIREON_FRONT_PORT), never the internal port.
        let public_port = inbounds::public_port(ib);
        let plugin = if ib.protocol == "shadowsocks" && ib.transport == "ws" {
            // Exactly the subscription link's plugin host.
            let ws_host = inbounds::ss_ws_plugin_host(
                ib, &global_host, &front);
            let ws_path = if ib.path.is_empty() { "/" } else { &ib.path };
            format!("v2ray-plugin;mode=websocket;host={ws_host};path={ws_path};mux=0{}",
                if ib.security == "tls" { ";tls" } else { "" })
        } else { String::new() };
        let public = subformats::Proxy {
            name: name.clone(),
            kind: if ib.protocol == "shadowsocks" { "ss".into() } else { ib.protocol.clone() },
            server: public_host.clone(), port: public_port,
            credential: cred.credential.clone(), method: method.clone(),
            transport: ib.transport.clone(), security: ib.security.clone(),
            sni: if front_ib || ib.sni.is_empty() { public_host.clone() } else { ib.sni.clone() },
            host: if front_ib || ib.host.is_empty() { public_host.clone() } else { ib.host.clone() },
            path: ib.path.clone(), plugin,
            reality_public_key: ib.extra.get("reality_public_key")
                .and_then(|v| v.as_str()).unwrap_or("").to_string(),
            reality_short_id: ib.extra.get("reality_short_id")
                .and_then(|v| v.as_str()).unwrap_or("").to_string(),
            sudoku_httpmask_mode: String::new(), sudoku_packed_downlink: false,
            insecure: false, pinned_ca256: String::new(),
            obfs_password: String::new(), up_mbps: 0, down_mbps: 0,
        };
        // Loopback variant: dial the core inbound directly. TLS that
        // a reverse proxy terminates (tls_mode=proxy) is absent here;
        // the SS-WS bridge port speaks plain WS.
        let loopback = {
            let mut p = public.clone();
            p.server = "127.0.0.1".into();
            p.port = ib.port;
            let proxy_tls = ib.extra.get("tls_mode").and_then(|v| v.as_str()) == Some("proxy");
            if proxy_tls || ib.extra.get("bridge").and_then(|v| v.as_bool()) == Some(true) {
                p.security = "none".into();
            }
            if !p.plugin.is_empty() {
                let ws_host = inbounds::ss_ws_plugin_host(
                    ib, &global_host, &front);
                let ws_path = if ib.path.is_empty() { "/" } else { &ib.path };
                p.plugin = format!("v2ray-plugin;mode=websocket;host={ws_host};path={ws_path};mux=0");
            }
            // Reality/TLS terminated by the core itself cannot be
            // dialled on loopback with a public SNI cert reliably.
            if p.security == "reality" { None } else { Some(p) }
        };
        targets.push(Target { name, protocol: ib.protocol.clone(),
            transport: ib.transport.clone(),
            public: Some(public), loopback, fixed: None,
            speed_limited: cred.down_kbps > 0 });
    }

    // WireGuard / MTProto: honest partial results (see module docs).
    for proto in ["wireguard", "mtproto"] {
        let ps = settings::protocol_settings(&map, proto);
        if !ps.enabled { continue; }
        let host = if ps.host.is_empty() { global_host.clone() } else { ps.host.clone() };
        let name = geo::config_name(&geo, proto);
        let (latency, test_type, err) = if proto == "mtproto" {
            match servers::tcp_probe(&host, ps.port, Duration::from_secs(3)).await {
                Ok(ms) => (json!(ms), "tcp_connect", Value::Null),
                Err(e) => (Value::Null, "tcp_connect", json!(e)),
            }
        } else {
            match servers::udp_probe(&host, ps.port, Duration::from_secs(3)).await {
                Ok(()) => (Value::Null, "udp_probe", Value::Null),
                Err(e) => (Value::Null, "udp_probe", json!(e)),
            }
        };
        targets.push(Target { name: name.clone(), protocol: proto.into(),
            transport: if proto == "wireguard" { "udp".into() } else { "tcp".into() },
            public: None, loopback: None, speed_limited: false,
            fixed: Some(json!({"name": name, "protocol": proto,
                "transport": if proto == "wireguard" { "udp" } else { "tcp" },
                "status": "unsupported", "latency_ms": latency,
                "download_mbps": null, "bytes": null, "duration_ms": null,
                "endpoint": format!("{host}:{}", ps.port),
                "endpoint_kind": "public", "test_type": test_type,
                "error": err,
                "note_code": if proto == "wireguard" { "wg_unsupported" }
                             else { "mtproto_unsupported" }})) });
    }
    (targets, tested_with)
}

// ---------------------------------------------------------------------
// sing-box client measurement
// ---------------------------------------------------------------------

/// Temporary sing-box client config: mixed inbound on loopback, the
/// tested config as the only outbound. Pure (tested).
pub fn client_config(proxy: &subformats::Proxy, mixed_port: u16,
    plugin_path: Option<&str>) -> Value
{
    let mut outbound = subformats::singbox_outbound(proxy);
    if !proxy.plugin.is_empty() {
        if let Some(p) = plugin_path {
            // sing-box resolves `plugin` as a bare name in PATH; an
            // absolute path fails with "plugin not found". Pass only
            // the basename — measure_via_singbox puts the plugin's
            // directory on the child process PATH.
            let base = std::path::Path::new(p).file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| p.to_string());
            outbound["plugin"] = json!(base);
        }
    }
    json!({
        "log": {"level": "error"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": mixed_port}],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": proxy.name},
    })
}

async fn measure_via_singbox(bin: &PathBuf, proxy: &subformats::Proxy,
    plugin_path: Option<&str>, host: &str)
    -> Result<(f64, Download), String>
{
    // Reserve-then-release an ephemeral port for the mixed inbound.
    let mixed_port = {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await
            .map_err(|e| format!("local port bind failed: {e}"))?;
        l.local_addr().map_err(|e| e.to_string())?.port()
    };
    let cfg = client_config(proxy, mixed_port, plugin_path);
    let cfg_path = std::env::temp_dir().join(format!(
        "vireon-speedtest-{}.json", crate::random_hex(8)));
    tokio::fs::write(&cfg_path, cfg.to_string()).await
        .map_err(|e| format!("write client config failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg_path,
            std::fs::Permissions::from_mode(0o600));
    }
    let result = async {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("run").arg("-c").arg(&cfg_path);
        // The outbound names the plugin by basename (sing-box PATH
        // lookup), so prepend the plugin's directory to PATH.
        if let Some(dir) = plugin_path
            .and_then(|p| std::path::Path::new(p).parent())
            .filter(|d| !d.as_os_str().is_empty())
        {
            let old = std::env::var_os("PATH").unwrap_or_default();
            let mut paths = vec![dir.to_path_buf()];
            paths.extend(std::env::split_paths(&old));
            if let Ok(joined) = std::env::join_paths(paths) {
                cmd.env("PATH", joined);
            }
        }
        let mut child = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn().map_err(|e| format!("sing-box start failed: {e}"))?;
        // Wait for the mixed inbound to accept (or the child to die).
        let mut up = false;
        for _ in 0..50 {
            if let Ok(Some(status)) = child.try_wait() {
                let out = child.wait_with_output().await
                    .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
                    .unwrap_or_default();
                let tail: String = out.chars().rev().take(300)
                    .collect::<String>().chars().rev().collect();
                return Err(format!("sing-box exited ({status}): {}", tail.trim()));
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", mixed_port)).await.is_ok() {
                up = true; break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !up {
            let _ = child.kill().await;
            return Err("sing-box client did not start in time".to_string());
        }
        let measured = async {
            let s = socks5_connect(mixed_port, host).await?;
            let lat = http_download(s, host, LATENCY_BYTES,
                Duration::from_secs(5), LATENCY_BYTES).await?;
            let s = socks5_connect(mixed_port, host).await?;
            let dl = http_download(s, host, DOWNLOAD_BYTES,
                DOWNLOAD_MAX, DOWNLOAD_BYTES).await?;
            Ok::<(f64, Download), String>((lat.ttfb_ms, dl))
        }.await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        measured
    }.await;
    let _ = tokio::fs::remove_file(&cfg_path).await;
    result
}

async fn run_target(t: &Target, singbox: Option<&PathBuf>,
    plugin: Option<&PathBuf>, host: &str) -> Value
{
    let mut item = pending_item(t);
    let Some(public) = &t.public else { return item; };
    item["endpoint"] = json!(format!("{}:{}", public.server, public.port));
    item["endpoint_kind"] = json!("public");
    if t.transport == "xhttp" {
        item["status"] = json!("unsupported");
        item["note_code"] = json!("xhttp_unsupported");
        return item;
    }
    let Some(bin) = singbox else {
        // No client core on the server: report only a real TCP
        // connect latency, clearly labelled — never a fake speed.
        item["status"] = json!("unsupported");
        item["note_code"] = json!("no_singbox");
        item["test_type"] = json!("tcp_connect");
        match servers::tcp_probe(&public.server, public.port,
            Duration::from_secs(3)).await {
            Ok(ms) => item["latency_ms"] = json!(ms),
            Err(e) => item["error"] = json!(e),
        }
        return item;
    };
    if !public.plugin.is_empty() && plugin.is_none() {
        item["status"] = json!("unsupported");
        item["note_code"] = json!("no_plugin");
        item["test_type"] = json!("tcp_connect");
        match servers::tcp_probe(&public.server, public.port,
            Duration::from_secs(3)).await {
            Ok(ms) => item["latency_ms"] = json!(ms),
            Err(e) => item["error"] = json!(e),
        }
        return item;
    }
    let plugin_str = plugin.map(|p| p.to_string_lossy().to_string());
    let attempt = |proxy: subformats::Proxy| {
        let bin = bin.clone();
        let plugin_str = plugin_str.clone();
        let host = host.to_string();
        async move {
            measure_via_singbox(&bin, &proxy, plugin_str.as_deref(), &host).await
        }
    };
    let mut outcome = attempt(public.clone()).await;
    if outcome.is_err() {
        if let Some(loopback) = &t.loopback {
            let lb = attempt(loopback.clone()).await;
            if lb.is_ok() {
                item["endpoint"] = json!(format!("{}:{}", loopback.server, loopback.port));
                item["endpoint_kind"] = json!("loopback");
                item["note_code"] = json!("loopback_fallback");
                outcome = lb;
            } else if let (Err(pub_e), Err(lb_e)) = (&outcome, &lb) {
                item["error"] = json!(format!("public: {pub_e}; loopback: {lb_e}"));
            }
        }
    }
    match outcome {
        Ok((latency_ms, dl)) => {
            item["status"] = json!("ok");
            item["latency_ms"] = json!(round1(latency_ms));
            item["download_mbps"] = json!(mbps(dl.body_bytes, dl.transfer_secs));
            item["bytes"] = json!(dl.body_bytes);
            item["duration_ms"] = json!((dl.transfer_secs * 1000.0).round() as i64);
            item["error"] = Value::Null;
            if t.speed_limited && item["note_code"].is_null() {
                item["note_code"] = json!("speed_limited");
            }
        }
        Err(e) => {
            item["status"] = json!("error");
            if item["error"].is_null() { item["error"] = json!(e); }
        }
    }
    item
}

async fn run_job(state: AppState) {
    let pool = state.pool().await;
    let host = speedtest_host();
    let (targets, tested_with) = build_targets(&pool).await;
    {
        let mut job = state.speedtest.inner.lock().await;
        job.tested_with = tested_with;
        job.items = targets.iter().map(pending_item).collect();
    }
    // Baseline: direct egress from the server itself.
    let baseline = match direct_download(&host, DOWNLOAD_BYTES, DOWNLOAD_MAX).await {
        Ok(dl) => json!({"name": "direct", "protocol": "direct",
            "status": "ok", "latency_ms": round1(dl.ttfb_ms),
            "download_mbps": mbps(dl.body_bytes, dl.transfer_secs),
            "bytes": dl.body_bytes,
            "duration_ms": (dl.transfer_secs * 1000.0).round() as i64,
            "endpoint": format!("{host}:80"), "endpoint_kind": "direct",
            "test_type": "direct", "error": null, "note_code": null}),
        Err(e) => json!({"name": "direct", "protocol": "direct",
            "status": "error", "latency_ms": null, "download_mbps": null,
            "bytes": null, "duration_ms": null,
            "endpoint": format!("{host}:80"), "endpoint_kind": "direct",
            "test_type": "direct", "error": e, "note_code": null}),
    };
    {
        let mut job = state.speedtest.inner.lock().await;
        job.baseline = Some(baseline);
    }
    let singbox = find_binary("VIREON_SINGBOX_BIN", "sing-box");
    let plugin = find_binary("VIREON_V2RAY_PLUGIN", "v2ray-plugin");
    for (i, t) in targets.iter().enumerate() {
        if t.fixed.is_some() { continue; }
        {
            let mut job = state.speedtest.inner.lock().await;
            if let Some(item) = job.items.get_mut(i) {
                item["status"] = json!("running");
            }
        }
        let item = match tokio::time::timeout(TARGET_TIMEOUT,
            run_target(t, singbox.as_ref(), plugin.as_ref(), &host)).await {
            Ok(v) => v,
            Err(_) => {
                let mut v = pending_item(t);
                v["status"] = json!("error");
                v["error"] = json!("test timeout");
                v
            }
        };
        let mut job = state.speedtest.inner.lock().await;
        if let Some(slot) = job.items.get_mut(i) { *slot = item; }
    }
    let mut job = state.speedtest.inner.lock().await;
    job.running = false;
    job.finished_at = crate::now();
}

// ---------------------------------------------------------------------
// Handlers (owner/admin only — enforced in auth::authorize)
// ---------------------------------------------------------------------

pub async fn get(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let job = state.speedtest.inner.lock().await;
    Ok(Json(job.to_json()))
}

pub async fn start(State(state): State<AppState>,
    Extension(ctx): Extension<AdminCtx>) -> ApiResult<(StatusCode, Json<Value>)>
{
    {
        let mut job = state.speedtest.inner.lock().await;
        if job.running {
            return Err(ApiError::conflict("speed test already running"));
        }
        let since = crate::now() - job.finished_at;
        if job.finished_at > 0 && since < cooldown_secs() {
            return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS,
                format!("speed test cooldown: retry in {}s", cooldown_secs() - since)));
        }
        *job = Job { running: true, started_at: crate::now(), ..Job::default() };
    }
    let pool = state.pool().await;
    audit::log(&pool, Some(ctx.admin_id), "speedtest.run", "", "").await;
    let task_state = state.clone();
    tokio::spawn(async move {
        if tokio::time::timeout(JOB_TIMEOUT, run_job(task_state.clone())).await.is_err() {
            let mut job = task_state.speedtest.inner.lock().await;
            job.running = false;
            job.finished_at = crate::now();
            job.error = Some("speed test timed out".into());
            for item in job.items.iter_mut() {
                if matches!(item["status"].as_str(), Some("pending" | "running")) {
                    item["status"] = json!("error");
                    item["error"] = json!("test timeout");
                }
            }
        }
    });
    let job = state.speedtest.inner.lock().await;
    Ok((StatusCode::ACCEPTED, Json(job.to_json())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(plugin: &str) -> subformats::Proxy {
        subformats::Proxy {
            name: "CZ | Shadowsocks WS".into(), kind: "ss".into(),
            server: "panel.example.com".into(), port: 443,
            credential: "pw".into(), method: "chacha20-ietf-poly1305".into(),
            transport: "ws".into(), security: "tls".into(),
            sni: "panel.example.com".into(), host: "panel.example.com".into(),
            path: "/vireon-ss".into(), plugin: plugin.into(),
            reality_public_key: String::new(), reality_short_id: String::new(),
            sudoku_httpmask_mode: String::new(), sudoku_packed_downlink: false,
            insecure: false, pinned_ca256: String::new(),
            obfs_password: String::new(), up_mbps: 0, down_mbps: 0,
        }
    }

    #[test]
    fn mbps_math() {
        assert_eq!(mbps(12_500_000, 1.0), 100.0);
        assert_eq!(mbps(1_000_000, 4.0), 2.0);
        assert_eq!(mbps(0, 1.0), 0.0);
        assert_eq!(mbps(100, 0.0), 0.0);
    }

    #[test]
    fn client_config_shape_and_plugin_path() {
        let cfg = client_config(
            &proxy("v2ray-plugin;mode=websocket;host=panel.example.com;path=/vireon-ss;tls"),
            18080, Some("/opt/vireon/v2ray-plugin"));
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 18080);
        assert_eq!(cfg["outbounds"][0]["type"], "shadowsocks");
        // Basename only: sing-box looks the plugin up in PATH and
        // rejects absolute paths ("plugin not found").
        assert_eq!(cfg["outbounds"][0]["plugin"], "v2ray-plugin");
        assert!(cfg["outbounds"][0]["plugin_opts"].as_str().unwrap()
            .contains("path=/vireon-ss"));
        assert_eq!(cfg["route"]["final"], "CZ | Shadowsocks WS");
        // No plugin path known: keep the bare name (PATH lookup by core).
        let cfg = client_config(&proxy("v2ray-plugin;mode=websocket"), 1, None);
        assert_eq!(cfg["outbounds"][0]["plugin"], "v2ray-plugin");
    }

    #[test]
    fn find_subslice_works() {
        assert_eq!(find_subslice(b"ab\r\n\r\ncd", b"\r\n\r\n"), Some(2));
        assert_eq!(find_subslice(b"abc", b"\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn http_download_counts_body_only() {
        // Local one-shot HTTP server: headers + exactly 5000 body bytes.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await;
            let head = "HTTP/1.0 200 OK\r\nContent-Length: 5000\r\n\r\n";
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(&vec![b'x'; 5000]).await.unwrap();
        });
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let dl = http_download(stream, "127.0.0.1", 5000,
            Duration::from_secs(5), 5000).await.unwrap();
        assert_eq!(dl.body_bytes, 5000);
        assert!(dl.ttfb_ms >= 0.0);
    }
}
