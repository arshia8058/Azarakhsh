//! Real host stats from /proc (Linux). Parsers are pure for unit tests.
use crate::{protocols::PROTOCOLS, settings, ApiResult, AppState};
use axum::{extract::{Query, State}, Json};
use serde::Deserialize;
use serde_json::{json, Value};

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

pub async fn collect_stats() -> Value {
    let cpu_a = parse_cpu_times(&read("/proc/stat")).unwrap_or((0, 0));
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let cpu_b = parse_cpu_times(&read("/proc/stat")).unwrap_or(cpu_a);
    let (mem_total, mem_avail) = parse_meminfo(&read("/proc/meminfo"));
    let (disk_total, disk_avail) = disk_usage("/");
    let (rx, tx) = parse_net_dev(&read("/proc/net/dev"));
    let cores = read("/proc/stat").lines().filter(|l| {
        l.starts_with("cpu") && l.chars().nth(3).map(|c| c.is_ascii_digit()).unwrap_or(false)
    }).count();
    json!({
        "cpu_percent": (cpu_percent(cpu_a, cpu_b) * 10.0).round() / 10.0,
        "cpu_cores": cores,
        "loadavg": parse_loadavg(&read("/proc/loadavg")),
        "memory": {"total_bytes": mem_total, "available_bytes": mem_avail,
                   "used_bytes": mem_total.saturating_sub(mem_avail),
                   "used_percent": if mem_total > 0 { ((mem_total - mem_avail) as f64 / mem_total as f64 * 1000.0).round() / 10.0 } else { 0.0 }},
        "disk": {"total_bytes": disk_total, "available_bytes": disk_avail,
                 "used_bytes": disk_total.saturating_sub(disk_avail),
                 "used_percent": if disk_total > 0 { ((disk_total - disk_avail) as f64 / disk_total as f64 * 1000.0).round() / 10.0 } else { 0.0 }},
        "uptime_seconds": parse_uptime(&read("/proc/uptime")) as i64,
        "network": {"rx_bytes": rx, "tx_bytes": tx},
        "hostname": read("/proc/sys/kernel/hostname").trim().to_string(),
    })
}

pub async fn stats(State(_state): State<crate::AppState>) -> ApiResult<Json<Value>> {
    Ok(Json(collect_stats().await))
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
    })
}

/// Protocol service list shared by dashboard + server endpoints. Status
/// reflects the persisted enabled flag only — no process probing.
pub async fn services_json(state: &AppState) -> Vec<Value> {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    PROTOCOLS.iter().map(|p| {
        let ps = settings::protocol_settings(&map, p);
        json!({"id": p, "name": p, "enabled": ps.enabled,
               "status": if ps.enabled { "enabled" } else { "disabled" },
               "port": ps.port})
    }).collect()
}

/// GET /api/server — frontend alias: stats + hostname/version/uptime/rx/tx/services.
pub async fn server_info(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let stats = collect_stats().await;
    let system = system_json(&stats);
    Ok(Json(json!({
        "hostname": stats["hostname"],
        "version": crate::VERSION,
        "uptime_seconds": stats["uptime_seconds"],
        "rx_bytes": stats["network"]["rx_bytes"],
        "tx_bytes": stats["network"]["tx_bytes"],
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

#[derive(Deserialize)]
pub struct LogsQ { pub lines: Option<usize> }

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
        Some(text) => Ok(Json(json!({"logs": last_lines(&text, n)}))),
        None => Ok(Json(json!({
            "logs": [],
            "note": "no panel log file available (logs go to the systemd journal by default; set VIREON_LOG_FILE or log_dir to enable file logs)",
        }))),
    }
}

#[cfg(test)]
mod tests {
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
}
