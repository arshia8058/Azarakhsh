//! Real host stats from /proc + cgroup v2 (Linux). Parsers are pure
//! for unit tests. Stage 4 adds resource sampling/history, live
//! network rate, TLS cert expiry and log search/filter.
use crate::{now, protocols::PROTOCOLS, settings, users, ApiResult, AppState};
use axum::{extract::{Query, State}, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

pub fn parse_cpu_times(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line.split_whitespace().skip(1)
        .filter_map(|s| s.parse().ok()).collect();
    if nums.len() < 4 { return None; }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0); // idle + iowait
    let total: u64 = nums.iter().sum();
    Some((idle, total))
}
pub fn cpu_percent(a: (u64, u64), b: (u64, u64)) -> f64 {
    let total_d = b.1.saturating_sub(a.1) as f64;
    let idle_d = b.0.saturating_sub(a.0) as f64;
    if total_d <= 0.0 { return 0.0; }
    ((1.0 - idle_d / total_d) * 100.0).clamp(0.0, 100.0)
}
pub fn parse_meminfo(s: &str) -> (u64, u64) {
    let mut total = 0u64; let mut avail = 0u64;
    for line in s.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("MemTotal:") => total = it.next().and_then(|v| v.parse().ok()).unwrap_or(0) * 1024,
            Some("MemAvailable:") => avail = it.next().and_then(|v| v.parse().ok()).unwrap_or(0) * 1024,
            _ => {}
        }
    }
    (total, avail)
}
pub fn parse_uptime(s: &str) -> f64 {
    s.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0.0)
}
pub fn parse_loadavg(s: &str) -> Vec<f64> {
    s.split_whitespace().take(3).filter_map(|v| v.parse().ok()).collect()
}
/// (rx_bytes, tx_bytes) summed over non-loopback interfaces.
pub fn parse_net_dev(s: &str) -> (u64, u64) {
    let (mut rx, mut tx) = (0u64, 0u64);
    for line in s.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else { continue };
        if iface.trim() == "lo" { continue; }
        let cols: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
        if cols.len() >= 9 { rx += cols[0]; tx += cols[8]; }
    }
    (rx, tx)
}
pub fn disk_usage(path: &str) -> (u64, u64) {
    unsafe {
        let c = std::ffi::CString::new(path).unwrap_or_default();
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 { return (0, 0); }
        let total = st.f_blocks as u64 * st.f_frsize as u64;
        let avail = st.f_bavail as u64 * st.f_frsize as u64;
        (total, avail)
    }
}

fn read(p: &str) -> String { std::fs::read_to_string(p).unwrap_or_default() }

// ---------- cgroup v2 (container-aware CPU/memory) ----------

/// usage_usec from /sys/fs/cgroup/cpu.stat.
pub fn parse_cgroup_cpu_usage_usec(s: &str) -> Option<u64> {
    s.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        match (it.next(), it.next()) {
            (Some("usage_usec"), Some(v)) => v.parse().ok(),
            _ => None,
        }
    })
}

/// Effective CPUs from /sys/fs/cgroup/cpu.max ("<quota> <period>" or
/// "max <period>"). None = unlimited / unparseable.
pub fn parse_cgroup_cpu_max(s: &str) -> Option<f64> {
    let mut it = s.split_whitespace();
    let quota: u64 = it.next()?.parse().ok()?;
    let period: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    if quota == 0 || period == 0 { return None; }
    Some(quota as f64 / period as f64)
}

/// memory.max value: None for "max" (unlimited) or unparseable.
pub fn parse_cgroup_memory_max(s: &str) -> Option<u64> {
    s.trim().parse().ok()
}

pub fn cgroup_cpu_percent(usage_a: u64, usage_b: u64, elapsed_usec: f64, cpus: f64) -> f64 {
    if elapsed_usec <= 0.0 || cpus <= 0.0 { return 0.0; }
    let used = usage_b.saturating_sub(usage_a) as f64;
    ((used / (elapsed_usec * cpus)) * 100.0).clamp(0.0, 100.0)
}

pub async fn collect_stats() -> Value {
    let stat_text = read("/proc/stat");
    let cores = stat_text.lines().filter(|l| {
        l.starts_with("cpu") && l.chars().nth(3).map(|c| c.is_ascii_digit()).unwrap_or(false)
    }).count();
    let cpu_a = parse_cpu_times(&stat_text).unwrap_or((0, 0));
    let cg_usage_a = parse_cgroup_cpu_usage_usec(&read("/sys/fs/cgroup/cpu.stat"));
    let started = std::time::Instant::now();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let elapsed_usec = started.elapsed().as_micros() as f64;
    let cpu_b = parse_cpu_times(&read("/proc/stat")).unwrap_or(cpu_a);
    let cg_usage_b = parse_cgroup_cpu_usage_usec(&read("/sys/fs/cgroup/cpu.stat"));
    // Prefer cgroup CPU when readable: in a container /proc/stat shows
    // the whole host, which overstates/understates this panel's share.
    let (cpu_pct, cpu_source) = match (cg_usage_a, cg_usage_b) {
        (Some(a), Some(b)) if b >= a => {
            let cpus = parse_cgroup_cpu_max(&read("/sys/fs/cgroup/cpu.max"))
                .unwrap_or(if cores > 0 { cores as f64 } else { 1.0 });
            (cgroup_cpu_percent(a, b, elapsed_usec, cpus), "cgroup_v2")
        }
        _ => (cpu_percent(cpu_a, cpu_b), "proc"),
    };
    let (host_mem_total, host_mem_avail) = parse_meminfo(&read("/proc/meminfo"));
    let cg_mem_current: Option<u64> = read("/sys/fs/cgroup/memory.current").trim().parse().ok();
    let cg_mem_max = parse_cgroup_memory_max(&read("/sys/fs/cgroup/memory.max"));
    // cgroup memory only when a real limit below host RAM is set;
    // otherwise /proc is the honest number.
    let (mem_total, mem_used, mem_source) = match (cg_mem_current, cg_mem_max) {
        (Some(current), Some(max))
            if max > 0 && (host_mem_total == 0 || max < host_mem_total) =>
            (max, current.min(max), "cgroup_v2"),
        _ => (host_mem_total, host_mem_total.saturating_sub(host_mem_avail), "proc"),
    };
    let mem_avail = mem_total.saturating_sub(mem_used);
    let (disk_total, disk_avail) = disk_usage("/");
    let (rx, tx) = parse_net_dev(&read("/proc/net/dev"));
    json!({
        "cpu_percent": (cpu_pct * 10.0).round() / 10.0,
        "cpu_cores": cores,
        "cpu_source": cpu_source,
        "loadavg": parse_loadavg(&read("/proc/loadavg")),
        "memory": {"total_bytes": mem_total, "available_bytes": mem_avail,
                   "used_bytes": mem_used, "source": mem_source,
                   "used_percent": if mem_total > 0 { (mem_used as f64 / mem_total as f64 * 1000.0).round() / 10.0 } else { 0.0 }},
        "disk": {"total_bytes": disk_total, "available_bytes": disk_avail,
                 "used_bytes": disk_total.saturating_sub(disk_avail),
                 "used_percent": if disk_total > 0 { ((disk_total - disk_avail) as f64 / disk_total as f64 * 1000.0).round() / 10.0 } else { 0.0 }},
        "uptime_seconds": parse_uptime(&read("/proc/uptime")) as i64,
        "network": {"rx_bytes": rx, "tx_bytes": tx},
        "hostname": read("/proc/sys/kernel/hostname").trim().to_string(),
        "resource_source": if cpu_source == "cgroup_v2" || mem_source == "cgroup_v2" {
            "cgroup_v2" } else { "proc" },
    })
}

// ---------- resource sampling / history / network rate ----------

pub const SAMPLE_MIN_INTERVAL_SECS: i64 = 30;
const SAMPLE_RETENTION_SECS: i64 = 30 * 86_400;

/// Bytes/sec between two counter readings; None on counter reset or
/// non-positive interval (never a guessed rate).
pub fn network_rate(prev: u64, cur: u64, dt_secs: i64) -> Option<f64> {
    if dt_secs <= 0 || cur < prev { return None; }
    Some(((cur - prev) as f64 / dt_secs as f64 * 10.0).round() / 10.0)
}

/// Sample current stats into resource_samples, throttled to >=30s.
/// Returns (rx_rate, tx_rate) vs the previous sample when computable.
/// Called on dashboard/server-stats requests — no background task, so
/// an idle panel costs nothing; history only covers observed periods.
pub async fn maybe_sample(pool: &SqlitePool, stats: &Value) -> (Option<f64>, Option<f64>) {
    let at = now();
    let prev = sqlx::query(
        "SELECT sampled_at,rx_bytes,tx_bytes,rx_rate_bytes_per_sec,tx_rate_bytes_per_sec \
         FROM resource_samples ORDER BY sampled_at DESC, id DESC LIMIT 1")
        .fetch_optional(pool).await.ok().flatten();
    let rx = stats["network"]["rx_bytes"].as_u64().unwrap_or(0);
    let tx = stats["network"]["tx_bytes"].as_u64().unwrap_or(0);
    if let Some(p) = &prev {
        let prev_at: i64 = p.get("sampled_at");
        if at - prev_at < SAMPLE_MIN_INTERVAL_SECS {
            // Throttled: report the last computed rate, insert nothing.
            return (p.get("rx_rate_bytes_per_sec"), p.get("tx_rate_bytes_per_sec"));
        }
    }
    let (rx_rate, tx_rate) = match &prev {
        Some(p) => {
            let dt = at - p.get::<i64, _>("sampled_at");
            (network_rate(p.get::<i64, _>("rx_bytes") as u64, rx, dt),
             network_rate(p.get::<i64, _>("tx_bytes") as u64, tx, dt))
        }
        None => (None, None),
    };
    let _ = sqlx::query(
        "INSERT INTO resource_samples(sampled_at,cpu_percent,memory_used_bytes,memory_total_bytes,\
         disk_used_bytes,disk_total_bytes,rx_bytes,tx_bytes,rx_rate_bytes_per_sec,tx_rate_bytes_per_sec,source) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?)")
        .bind(at)
        .bind(stats["cpu_percent"].as_f64().unwrap_or(0.0))
        .bind(stats["memory"]["used_bytes"].as_u64().unwrap_or(0) as i64)
        .bind(stats["memory"]["total_bytes"].as_u64().unwrap_or(0) as i64)
        .bind(stats["disk"]["used_bytes"].as_u64().unwrap_or(0) as i64)
        .bind(stats["disk"]["total_bytes"].as_u64().unwrap_or(0) as i64)
        .bind(rx as i64).bind(tx as i64)
        .bind(rx_rate).bind(tx_rate)
        .bind(stats["resource_source"].as_str().unwrap_or("proc"))
        .execute(pool).await;
    let _ = sqlx::query("DELETE FROM resource_samples WHERE sampled_at<?")
        .bind(at - SAMPLE_RETENTION_SECS).execute(pool).await;
    (rx_rate, tx_rate)
}

/// Attach live network rate + TLS status to a stats object.
pub async fn enrich_stats(pool: &SqlitePool, stats: &mut Value) {
    let (rx_rate, tx_rate) = maybe_sample(pool, stats).await;
    stats["network"]["rx_rate_bytes_per_sec"] = json!(rx_rate);
    stats["network"]["tx_rate_bytes_per_sec"] = json!(tx_rate);
    stats["tls"] = tls_status(pool).await;
}

#[derive(Deserialize)]
pub struct HistoryQ { pub hours: Option<i64> }

/// GET /api/server/resources/history?hours=24
pub async fn resources_history(State(state): State<AppState>, Query(q): Query<HistoryQ>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let mut stats = collect_stats().await;
    enrich_stats(&pool, &mut stats).await;
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let since = now() - hours * 3600;
    let rows = sqlx::query(
        "SELECT * FROM (SELECT * FROM resource_samples WHERE sampled_at>=? ORDER BY sampled_at DESC, id DESC LIMIT 2000) ORDER BY sampled_at ASC, id ASC")
        .bind(since).fetch_all(&pool).await?;
    let items: Vec<Value> = rows.iter().map(|r| {
        let mem_total: i64 = r.get("memory_total_bytes");
        let mem_used: i64 = r.get("memory_used_bytes");
        json!({
            "sampled_at": r.get::<i64, _>("sampled_at"),
            "cpu_percent": r.get::<f64, _>("cpu_percent"),
            "memory_used_bytes": mem_used, "memory_total_bytes": mem_total,
            "memory_percent": if mem_total > 0 {
                (mem_used as f64 / mem_total as f64 * 1000.0).round() / 10.0 } else { 0.0 },
            "disk_used_bytes": r.get::<i64, _>("disk_used_bytes"),
            "disk_total_bytes": r.get::<i64, _>("disk_total_bytes"),
            "rx_bytes": r.get::<i64, _>("rx_bytes"),
            "tx_bytes": r.get::<i64, _>("tx_bytes"),
            "rx_rate_bytes_per_sec": r.get::<Option<f64>, _>("rx_rate_bytes_per_sec"),
            "tx_rate_bytes_per_sec": r.get::<Option<f64>, _>("tx_rate_bytes_per_sec"),
            "source": r.get::<String, _>("source"),
        })
    }).collect();
    Ok(Json(json!({"items": items, "hours": hours,
                   "sample_interval_seconds": SAMPLE_MIN_INTERVAL_SECS,
                   "network": stats["network"], "tls": stats["tls"]})))
}

// ---------- TLS certificate expiry ----------

/// Parse openssl `-enddate` output ("notAfter=Jan  2 15:04:05 2030 GMT")
/// to epoch seconds. None on anything unexpected — never guessed.
pub fn parse_openssl_enddate(s: &str) -> Option<i64> {
    let value = s.trim().strip_prefix("notAfter=")?.trim();
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() < 4 { return None; }
    let month = match parts[0] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6,
        "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let mut tp = parts[2].split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next()?.parse().ok()?;
    let year: i64 = parts[3].parse().ok()?;
    if !(1..=31).contains(&day) || hh > 23 || mm > 59 || ss > 60 { return None; }
    Some(users::epoch_days_from_ymd(year, month, day) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// TLS status from the optional `tls_cert_path` setting, parsed with
/// the openssl CLI when available. Unknown stays unknown.
pub async fn tls_status(pool: &SqlitePool) -> Value {
    let path = settings::get(pool, "tls_cert_path").await;
    let path = path.trim();
    if path.is_empty() {
        return json!({"configured": false, "status": "unknown",
                      "reason": "tls_cert_path not configured",
                      "expires_at": null, "days_left": null});
    }
    if !std::path::Path::new(path).is_file() {
        return json!({"configured": true, "status": "unknown", "path": path,
                      "reason": "certificate file not found",
                      "expires_at": null, "days_left": null});
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::process::Command::new("openssl")
            .args(["x509", "-enddate", "-noout", "-in", path])
            .output(),
    ).await;
    let expires_at = match output {
        Ok(Ok(out)) if out.status.success() =>
            parse_openssl_enddate(&String::from_utf8_lossy(&out.stdout)),
        _ => None,
    };
    match expires_at {
        Some(exp) => {
            let days_left = (exp - now()).div_euclid(86_400);
            json!({"configured": true, "path": path,
                   "status": if days_left < 0 { "expired" }
                             else if days_left < 14 { "expiring" } else { "ok" },
                   "expires_at": exp, "days_left": days_left})
        }
        None => json!({"configured": true, "status": "unknown", "path": path,
                       "reason": "could not parse certificate (openssl unavailable or invalid file)",
                       "expires_at": null, "days_left": null}),
    }
}

pub async fn stats(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let mut stats = collect_stats().await;
    enrich_stats(&pool, &mut stats).await;
    Ok(Json(stats))
}

/// Flat frontend `system` shape derived from collect_stats().
pub fn system_json(stats: &Value) -> Value {
    json!({
        "cpu_percent": stats["cpu_percent"],
        "cpu_cores": stats["cpu_cores"],
        "loadavg": stats["loadavg"],
        "memory_used_bytes": stats["memory"]["used_bytes"],
        "memory_total_bytes": stats["memory"]["total_bytes"],
        "memory_available_bytes": stats["memory"]["available_bytes"],
        "disk_used_bytes": stats["disk"]["used_bytes"],
        "disk_total_bytes": stats["disk"]["total_bytes"],
        "disk_available_bytes": stats["disk"]["available_bytes"],
        "uptime_seconds": stats["uptime_seconds"],
        "hostname": stats["hostname"],
        "rx_bytes": stats["network"]["rx_bytes"],
        "tx_bytes": stats["network"]["tx_bytes"],
        "rx_rate_bytes_per_sec": stats["network"]["rx_rate_bytes_per_sec"],
        "tx_rate_bytes_per_sec": stats["network"]["tx_rate_bytes_per_sec"],
        "resource_source": stats["resource_source"],
        "tls": stats["tls"],
    })
}

/// Protocol service list shared by dashboard + server endpoints.
/// Enabled alone is NEVER "running"/healthy: without listener +
/// handshake/auth + recent-bytes evidence the honest state is
/// needs_review (ping/connect-only must not render green).
pub async fn services_json(state: &AppState) -> Vec<Value> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    PROTOCOLS.iter().map(|p| {
        let ps = settings::protocol_settings(&map, p);
        // Per-core version, only as reported by that core's sync
        // script (probed from the binary); null = not reported yet,
        // never guessed and never the panel version.
        let (engine, core) = crate::protocols::core_for_protocol(p);
        let core_version = map.get(&format!("sync_{engine}_core_version"))
            .map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        json!({"id": p, "name": p, "enabled": ps.enabled,
               "status": if ps.enabled { "needs_review" } else { "disabled" },
               "health_state": if ps.enabled { "needs_review" } else { "disabled" },
               "core": core, "core_version": core_version,
               "port": ps.port})
    }).collect()
}

/// GET /api/server — frontend alias: stats + hostname/version/uptime/rx/tx/services.
pub async fn server_info(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let mut stats = collect_stats().await;
    enrich_stats(&pool, &mut stats).await;
    let system = system_json(&stats);
    Ok(Json(json!({
        "hostname": stats["hostname"],
        "version": crate::VERSION,
        "uptime_seconds": stats["uptime_seconds"],
        "rx_bytes": stats["network"]["rx_bytes"],
        "tx_bytes": stats["network"]["tx_bytes"],
        "rx_rate_bytes_per_sec": stats["network"]["rx_rate_bytes_per_sec"],
        "tx_rate_bytes_per_sec": stats["network"]["tx_rate_bytes_per_sec"],
        "network": stats["network"],
        "tls": stats["tls"],
        "resource_source": stats["resource_source"],
        "cpu_percent": stats["cpu_percent"],
        "memory_used_bytes": system["memory_used_bytes"],
        "memory_total_bytes": system["memory_total_bytes"],
        "disk_used_bytes": system["disk_used_bytes"],
        "disk_total_bytes": system["disk_total_bytes"],
        "system": system,
        "services": services_json(&state).await,
        "stats": stats,
    })))
}
pub async fn list_servers(State(_state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let s = collect_stats().await;
    Ok(Json(json!({"items": [{"name": "local", "hostname": s["hostname"], "stats": s}]})))
}
pub async fn health(State(state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&pool).await.is_ok();
    Ok(Json(json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "ok": db_ok,
        "database": db_ok,
        "version": crate::VERSION,
        "uptime_seconds": parse_uptime(&read("/proc/uptime")) as i64,
        "checks": [
            {"name": "database", "ok": db_ok,
             "status": if db_ok { "ok" } else { "error" }},
        ],
    })))
}

/// One real TCP-connect probe with a hard timeout. Independent per
/// protocol: a failure (DNS, refused, timeout) is reported with its
/// reason and never marks other protocols offline. No ICMP is used, so
/// ICMP filtering cannot produce a false "offline".
pub async fn tcp_probe(host: &str, port: i64, timeout: std::time::Duration)
    -> Result<f64, String>
{
    if !(1..=65535).contains(&port) { return Err("invalid port".into()); }
    let start = std::time::Instant::now();
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port as u16)))
        .await.map_err(|_| "dns resolve timeout".to_string())?
        .map_err(|e| format!("dns resolve failed: {e}"))?;
    let addr = addrs.into_iter().next()
        .ok_or_else(|| "dns resolve returned no addresses".to_string())?;
    let remaining = timeout.checked_sub(start.elapsed())
        .ok_or_else(|| "timeout".to_string())?;
    tokio::time::timeout(remaining, tokio::net::TcpStream::connect(addr))
        .await.map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect failed: {e}"))?;
    Ok((start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0)
}

/// Connected-UDP probe: send one byte, wait briefly. An ICMP
/// port-unreachable surfaces as ECONNREFUSED on recv => offline.
/// Silence means open-or-filtered => Ok (caller reports "unknown").
pub async fn udp_probe(host: &str, port: i64, timeout: std::time::Duration)
    -> Result<(), String>
{
    if !(1..=65535).contains(&port) { return Err("invalid port".into()); }
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port as u16)))
        .await.map_err(|_| "dns resolve timeout".to_string())?
        .map_err(|e| format!("dns resolve failed: {e}"))?;
    let addr = addrs.into_iter().next()
        .ok_or_else(|| "dns resolve returned no addresses".to_string())?;
    let bind: std::net::SocketAddr = if addr.is_ipv6() { "[::]:0".parse().unwrap() }
        else { "0.0.0.0:0".parse().unwrap() };
    let sock = tokio::net::UdpSocket::bind(bind).await
        .map_err(|e| format!("udp bind failed: {e}"))?;
    sock.connect(addr).await.map_err(|e| format!("udp connect failed: {e}"))?;
    sock.send(&[0u8]).await.map_err(|e| format!("udp send failed: {e}"))?;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(std::time::Duration::from_millis(800), sock.recv(&mut buf)).await {
        Ok(Ok(_)) => Ok(()),                       // something answered
        Ok(Err(e)) => Err(format!("udp refused: {e}")), // ICMP unreachable
        Err(_) => Ok(()),                          // silence: open|filtered
    }
}

/// GET /api/server/health-check (auth) — concurrent TCP-connect checks
/// (3s timeout each) against every configured protocol host:port.
/// Latency here is TCP connect time, not ICMP ping and not proof the
/// protocol handshake works; `test_type` says exactly what was measured.
pub fn classify_health(enabled: bool, tcp_ok: Option<bool>, latency_ms: Option<f64>, handshake_ok: Option<bool>) -> &'static str {
    if !enabled { return "offline"; }
    match (tcp_ok, handshake_ok) {
        (Some(false), _) => "unreachable",
        (Some(true), Some(true)) if latency_ms.is_some_and(|m| m > 1000.0) => "degraded",
        (Some(true), Some(true)) => "online",
        (Some(true), Some(false)) => "degraded",
        _ => "unknown",
    }
}
pub async fn health_check(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let global_host = map.get("host").cloned().unwrap_or_else(|| "example.com".into());
    let checked_at = crate::now();
    let mut tasks = Vec::new();
    let front = crate::inbounds::effective_front_domain_from_map(&map);
    let entry_ip = map.get("entry_public_ip").cloned().unwrap_or_default();
    for proto in PROTOCOLS {
        let ps = settings::protocol_settings(&map, proto);
        // Probe the endpoint clients actually dial, not raw settings.
        let host = if proto == "mtproto" {
            crate::protocols::mtproto_endpoint_host(&ps.host, &global_host, &front, &entry_ip, ps.port, crate::inbounds::front_port())
        } else if matches!(proto, "wireguard" | "hysteria2" | "sudoku") {
            crate::protocols::direct_endpoint_host(&ps.host, &global_host, &front, &entry_ip)
        } else if !front.is_empty() { front.clone() }
        else if ps.host.is_empty() { global_host.clone() } else { ps.host.clone() };
        tasks.push(tokio::spawn(async move {
            if !ps.enabled {
                return json!({"protocol": proto, "host": host, "port": ps.port,
                    "enabled": false, "online": false, "status": "disabled",
                    "latency_ms": null, "last_checked": checked_at,
                    "test_type": "tcp_connect", "error": "protocol disabled"});
            }
            // UDP protocols (hysteria2/wireguard) cannot be TCP-probed:
            // the old code reported them offline even when healthy.
            // A connected-UDP probe only proves "not ICMP-refused":
            // status stays "unknown", never a fake online/offline.
            if matches!(proto, "hysteria2" | "wireguard") {
                return match udp_probe(&host, ps.port, std::time::Duration::from_secs(3)).await {
                    Ok(()) => json!({"protocol": proto, "host": host, "port": ps.port,
                        "enabled": true, "online": null, "status": "needs_review", "health_state": "needs_review",
                        "latency_ms": null, "last_checked": checked_at,
                        "test_type": "udp_icmp", "error": "udp port not refused; handshake not verified"}),
                    Err(e) => json!({"protocol": proto, "host": host, "port": ps.port,
                        "enabled": true, "online": false, "status": "data_disruption", "health_state": "data_disruption",
                        "latency_ms": null, "last_checked": checked_at,
                        "test_type": "udp_icmp", "error": e}),
                };
            }
            match tcp_probe(&host, ps.port, std::time::Duration::from_secs(3)).await {
                Ok(ms) => json!({"protocol": proto, "host": host, "port": ps.port,
                    "enabled": true, "online": null, "status": "needs_review",
                    "health_state": "needs_review",
                    "latency_ms": ms, "last_checked": checked_at,
                    "test_type": "tcp_connect", "error": null}),
                Err(e) => json!({"protocol": proto, "host": host, "port": ps.port,
                    "enabled": true, "online": false, "status": "data_disruption",
                    "health_state": "data_disruption",
                    "latency_ms": null, "last_checked": checked_at,
                    "test_type": "tcp_connect", "error": e}),
            }
        }));
    }
    let mut items = Vec::new();
    for t in tasks {
        items.push(t.await.unwrap_or_else(|_| json!({"status": "error",
            "online": false, "error": "probe task failed"})));
    }
    for item in &mut items {
        let route = if item["host"].as_str().is_some_and(|h| h == front) { "cdn" } else { "direct" };
        item["route"] = json!(route);
        item["tcp"] = json!(if item["latency_ms"].is_number() { "ok" } else if item["enabled"].as_bool()==Some(true) { "failed" } else { "not_tested" });
        item["tls"] = json!("not_tested"); item["handshake"] = json!("not_tested");
        item["data_transfer"] = json!("not_tested");
        item["health_state"] = json!(classify_health(item["enabled"].as_bool().unwrap_or(false),
            if item["latency_ms"].is_number() { Some(true) } else if item["enabled"].as_bool()==Some(true) { Some(false) } else { None },
            item["latency_ms"].as_f64(), None));
        item["status"] = item["health_state"].clone();
    }
    // Persist last result per protocol for /api/protocols/diagnostics.
    for item in &items {
        if let Some(proto) = item["protocol"].as_str() {
            let _ = settings::set(&pool, &format!("diag_{proto}_status"),
                item["status"].as_str().unwrap_or("unknown")).await;
            let _ = settings::set(&pool, &format!("diag_{proto}_last_checked"),
                &checked_at.to_string()).await;
            let _ = settings::set(&pool, &format!("diag_{proto}_latency_ms"),
                &item["latency_ms"].as_f64().map(|v| v.to_string()).unwrap_or_default()).await;
            let _ = settings::set(&pool, &format!("diag_{proto}_error"),
                item["error"].as_str().unwrap_or("")).await;
            let _ = settings::set(&pool, &format!("diag_{proto}_test_type"),
                item["test_type"].as_str().unwrap_or("")).await;
        }
    }
    let geo = crate::geo::from_map(&map);
    Ok(Json(json!({"items": items, "checked_at": checked_at,
                   "test_type": "tcp_connect", "timeout_seconds": 3,
                   "geo": geo.to_json()})))
}

#[derive(Deserialize)]
pub struct LogsQ {
    pub lines: Option<usize>,
    /// Case-insensitive substring search.
    pub q: Option<String>,
    /// Level filter: error|warn|info|debug|trace (word match, case-insensitive).
    pub level: Option<String>,
}

/// Filter log lines by search text and/or level (pure, for tests).
pub fn filter_logs(lines: &[String], q: Option<&str>, level: Option<&str>) -> Vec<String> {
    let q = q.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let level = level.map(|s| s.trim().to_ascii_uppercase()).filter(|s| !s.is_empty());
    lines.iter().filter(|line| {
        if let Some(q) = &q {
            if !line.to_ascii_lowercase().contains(q.as_str()) { return false; }
        }
        if let Some(level) = &level {
            // Word-ish match so "error" does not match "errors=0" counts
            // inside unrelated words, but "[ERROR]" / "ERROR:" match.
            let upper = line.to_ascii_uppercase();
            let hit = upper.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == level || (level == "WARN" && w == "WARNING"));
            if !hit { return false; }
        }
        true
    }).cloned().collect()
}

/// Last `n` lines of `text` (pure, for tests).
pub fn last_lines(text: &str, n: usize) -> Vec<String> {
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(n);
    all[start..].iter().map(|l| l.to_string()).collect()
}

/// Read at most the last ~2 MiB of a file (log tail without loading it all).
fn read_tail(path: &std::path::Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    const CAP: u64 = 2 * 1024 * 1024;
    if len > CAP {
        f.seek(SeekFrom::Start(len - CAP)).ok()?;
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).to_string();
    // Drop a possibly partial first line when we seeked into the middle.
    if len > CAP {
        if let Some(idx) = text.find('\n') {
            return Some(text[idx + 1..].to_string());
        }
    }
    Some(text)
}

/// GET /api/server/logs?lines=N — tail of the panel log file.
/// Source is fixed server-side (state log_file from config `log_dir`,
/// else $VIREON_LOG_FILE, else /var/log/vireon/vireon.log); there is no
/// path parameter. Missing file => empty list with a note (the installer
/// sends panel logs to the systemd journal, so this is the common case).
pub async fn logs(State(state): State<AppState>, Query(q): Query<LogsQ>)
    -> ApiResult<Json<Value>>
{
    let n = q.lines.unwrap_or(200).clamp(1, 1000);
    let path = state.log_file.clone()
        .or_else(|| std::env::var("VIREON_LOG_FILE").ok()
            .filter(|v| !v.is_empty()).map(std::path::PathBuf::from))
        .unwrap_or_else(|| std::path::PathBuf::from("/var/log/vireon/vireon.log"));
    match read_tail(&path) {
        Some(text) => {
            let all: Vec<String> = text.lines().map(|l| l.to_string()).collect();
            let filtered = filter_logs(&all, q.q.as_deref(), q.level.as_deref());
            let matched = filtered.len();
            Ok(Json(json!({
                "logs": last_lines(&filtered.join("\n"), n),
                "matched": matched,
                "q": q.q, "level": q.level,
            })))
        }
        None => Ok(Json(json!({
            "logs": [], "matched": 0,
            "note": "no panel log file available (logs go to the systemd journal by default; set VIREON_LOG_FILE or log_dir to enable file logs)",
        }))),
    }
}

#[cfg(test)]
mod tests {
    #[test] fn health_states_honest() {
        assert_eq!(classify_health(true,Some(true),Some(10.0),None),"unknown");
        assert_eq!(classify_health(true,Some(true),Some(10.0),Some(true)),"online");
        assert_eq!(classify_health(true,Some(false),None,None),"unreachable");
        assert_eq!(classify_health(false,None,None,None),"offline");
    }
    use super::*;
    #[test]
    fn parsers() {
        let stat = "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0\n";
        assert_eq!(parse_cpu_times(stat), Some((800, 1000)));
        assert!((cpu_percent((800, 1000), (900, 1200)) - 50.0).abs() < 0.01);
        let (t, a) = parse_meminfo("MemTotal: 1024000 kB\nMemAvailable: 512000 kB\n");
        assert_eq!(t, 1024000 * 1024); assert_eq!(a, 512000 * 1024);
        assert_eq!(parse_uptime("12345.67 999.0"), 12345.67);
        let dev = "h1\nh2\n lo: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\n eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(dev), (1000, 2000));
    }
    #[test]
    fn last_lines_tails() {
        assert_eq!(last_lines("a\nb\nc\n", 2), vec!["b", "c"]);
        assert_eq!(last_lines("a\nb", 100).len(), 2);
        assert!(last_lines("", 10).is_empty());
    }
    #[test]
    fn cgroup_parsers() {
        assert_eq!(parse_cgroup_cpu_usage_usec("usage_usec 123456\nuser_usec 1\n"),
                   Some(123456));
        assert_eq!(parse_cgroup_cpu_usage_usec(""), None);
        assert_eq!(parse_cgroup_cpu_max("50000 100000\n"), Some(0.5));
        assert_eq!(parse_cgroup_cpu_max("max 100000\n"), None);
        assert_eq!(parse_cgroup_memory_max("1073741824\n"), Some(1073741824));
        assert_eq!(parse_cgroup_memory_max("max\n"), None);
        // 30ms of CPU in 60ms wall on 1 CPU = 50%; on 0.5 CPU = 100%.
        assert!((cgroup_cpu_percent(0, 30_000, 60_000.0, 1.0) - 50.0).abs() < 0.01);
        assert!((cgroup_cpu_percent(0, 30_000, 60_000.0, 0.5) - 100.0).abs() < 0.01);
    }
    #[test]
    fn network_rate_math() {
        assert_eq!(network_rate(1000, 3000, 10), Some(200.0));
        assert_eq!(network_rate(3000, 1000, 10), None); // counter reset
        assert_eq!(network_rate(1000, 3000, 0), None);
    }
    #[test]
    fn openssl_enddate_parsing() {
        assert_eq!(parse_openssl_enddate("notAfter=Jan  2 00:00:00 2030 GMT\n"),
                   Some(1_893_542_400));
        assert_eq!(parse_openssl_enddate("notAfter=Dec 31 23:59:59 2029 GMT"),
                   Some(1_893_455_999));
        assert_eq!(parse_openssl_enddate("garbage"), None);
        assert_eq!(parse_openssl_enddate("notAfter=Foo 2 00:00:00 2030 GMT"), None);
    }
    #[test]
    fn log_filtering() {
        let lines: Vec<String> = [
            "2026-01-01 INFO panel started",
            "2026-01-01 ERROR db connection failed",
            "2026-01-01 WARN disk almost full",
            "2026-01-01 INFO errors=0 heartbeat",
        ].iter().map(|s| s.to_string()).collect();
        assert_eq!(filter_logs(&lines, None, Some("error")).len(), 1);
        assert_eq!(filter_logs(&lines, None, Some("warn")).len(), 1);
        assert_eq!(filter_logs(&lines, Some("DISK"), None).len(), 1);
        assert_eq!(filter_logs(&lines, Some("panel"), Some("info")).len(), 1);
        assert_eq!(filter_logs(&lines, Some("panel"), Some("error")).len(), 0);
        assert_eq!(filter_logs(&lines, None, None).len(), 4);
    }
}
