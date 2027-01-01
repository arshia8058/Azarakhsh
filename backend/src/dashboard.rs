use crate::{auth::AdminCtx, now, servers, settings, telemetry, ApiResult, AppState};
use axum::{extract::State, Extension, Json};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;

/// Civil date (UTC) for an epoch day count — Howard Hinnant's algorithm,
/// avoids a chrono dependency for the traffic_daily date series.
pub fn ymd_from_epoch_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn date_string(epoch_secs: i64) -> String {
    let (y, m, d) = ymd_from_epoch_days(epoch_secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Newest backup timestamp from the history table and/or files in the
/// backup dir (CLI backups land there too), whichever is later.
fn latest_backup_file_mtime(dir: &std::path::Path) -> Option<i64> {
    let mut latest: Option<i64> = None;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten().take(1000) {
            if let Ok(meta) = e.metadata() {
                if meta.is_file() {
                    if let Ok(mtime) = meta.modified() {
                        if let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH) {
                            let t = dur.as_secs() as i64;
                            latest = Some(latest.map_or(t, |l: i64| l.max(t)));
                        }
                    }
                }
            }
        }
    }
    latest
}

pub async fn dashboard(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let t = now();
    // Operator isolation: counts/traffic only over their own users.
    let scope = if ctx.is_operator() { " WHERE owner_admin_id=?" } else { "" };
    // Status precedence mirrors users::user_status:
    // disabled > not_started > expired > volume_exceeded > active.
    let sql = format!(
        "SELECT COUNT(*) AS total, \
                COALESCE(SUM(enabled),0) AS enabled, \
                COALESCE(SUM(CASE WHEN enabled=0 THEN 1 ELSE 0 END),0) AS disabled, \
                COALESCE(SUM(CASE WHEN enabled=1 AND start_at IS NOT NULL AND start_at>? THEN 1 ELSE 0 END),0) AS not_started, \
                COALESCE(SUM(CASE WHEN enabled=1 AND (start_at IS NULL OR start_at<=?) \
                    AND expires_at IS NOT NULL AND expires_at>0 AND expires_at<=? THEN 1 ELSE 0 END),0) AS expired, \
                COALESCE(SUM(CASE WHEN enabled=1 AND (start_at IS NULL OR start_at<=?) \
                    AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
                    AND volume_limit_bytes>0 AND upload_bytes+download_bytes>=volume_limit_bytes THEN 1 ELSE 0 END),0) AS volume_exceeded, \
                COALESCE(SUM(CASE WHEN enabled=1 AND (start_at IS NULL OR start_at<=?) \
                    AND (expires_at IS NULL OR expires_at=0 OR expires_at>?) \
                    AND (volume_limit_bytes=0 OR upload_bytes+download_bytes<volume_limit_bytes) THEN 1 ELSE 0 END),0) AS active, \
                COALESCE(SUM(upload_bytes),0) AS up, COALESCE(SUM(download_bytes),0) AS down, \
                COALESCE(SUM(CASE WHEN volume_limit_bytes>0 THEN volume_limit_bytes ELSE 0 END),0) AS limit_bytes, \
                COALESCE(SUM(CASE WHEN volume_limit_bytes>0 \
                    THEN MAX(volume_limit_bytes-upload_bytes-download_bytes,0) ELSE 0 END),0) AS remaining_bytes \
         FROM users{scope}");
    let mut q = sqlx::query(&sql);
    for _ in 0..7 { q = q.bind(t); }
    if ctx.is_operator() { q = q.bind(ctx.admin_id); }
    let row = q.fetch_one(&pool).await?;
    let total: i64 = row.get("total");
    let enabled: i64 = row.get("enabled");
    let disabled: i64 = row.get("disabled");
    let expired: i64 = row.get("expired");
    let volume_exceeded: i64 = row.get("volume_exceeded");
    let not_started: i64 = row.get("not_started");
    let active: i64 = row.get("active");
    let up: i64 = row.get("up");
    let down: i64 = row.get("down");
    let limit_bytes: i64 = row.get("limit_bytes");
    let remaining_bytes: i64 = row.get("remaining_bytes");

    // traffic_daily: last 14 days (UTC), real sums, zero-filled.
    let since = date_string(t - 13 * 86_400);
    let daily_rows = if ctx.is_operator() {
        sqlx::query(
            "SELECT td.day AS day, COALESCE(SUM(td.upload_bytes),0) AS up, \
                    COALESCE(SUM(td.download_bytes),0) AS down \
             FROM traffic_daily td JOIN users u ON u.id=td.user_id \
             WHERE td.day>=? AND u.owner_admin_id=? GROUP BY td.day")
            .bind(&since).bind(ctx.admin_id).fetch_all(&pool).await?
    } else {
        sqlx::query(
            "SELECT day, COALESCE(SUM(upload_bytes),0) AS up, COALESCE(SUM(download_bytes),0) AS down \
             FROM traffic_daily WHERE day>=? GROUP BY day")
            .bind(&since).fetch_all(&pool).await?
    };
    let mut by_day: HashMap<String, (i64, i64)> = HashMap::new();
    for r in &daily_rows {
        by_day.insert(r.get::<String, _>("day"), (r.get("up"), r.get("down")));
    }
    let traffic_daily: Vec<Value> = (0..14).map(|i| {
        let date = date_string(t - (13 - i) * 86_400);
        let (u, d) = by_day.get(&date).copied().unwrap_or((0, 0));
        json!({"date": date, "bytes": u + d, "upload_bytes": u, "download_bytes": d})
    }).collect();

    // Recent events: full roles see all, operators only their own
    // actions, viewers none (audit is off-limits to them).
    let events = if ctx.is_viewer() {
        vec![]
    } else if ctx.is_operator() {
        sqlx::query(
            "SELECT id,action,target,detail,created_at FROM audit_log \
             WHERE admin_id=? ORDER BY id DESC LIMIT 10")
            .bind(ctx.admin_id).fetch_all(&pool).await?
    } else {
        sqlx::query(
            "SELECT id,action,target,detail,created_at FROM audit_log ORDER BY id DESC LIMIT 10")
            .fetch_all(&pool).await?
    };
    let (backups, latest_backup) = if ctx.is_full() {
        let backups: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backups").fetch_one(&pool).await?;
        let latest_backup_row: Option<i64> =
            sqlx::query_scalar("SELECT MAX(created_at) FROM backups").fetch_one(&pool).await?;
        let latest = [latest_backup_row, latest_backup_file_mtime(&state.backup_dir)]
            .into_iter().flatten().max();
        (backups, latest)
    } else { (0, None) };

    // Real alerts only; empty when nothing needs attention.
    let mut alerts: Vec<Value> = vec![];
    if expired > 0 {
        alerts.push(json!({"type": "expired_users", "count": expired,
            "message": format!("{expired} user(s) expired")}));
    }
    if volume_exceeded > 0 {
        alerts.push(json!({"type": "volume_exceeded", "count": volume_exceeded,
            "message": format!("{volume_exceeded} user(s) exceeded their volume limit")}));
    }
    if ctx.is_full() {
        match latest_backup {
            None => alerts.push(json!({"type": "no_backup",
                "message": "no backup has been created yet"})),
            Some(ts) if t - ts > 7 * 86_400 => alerts.push(json!({
                "type": "backup_old", "age_days": (t - ts) / 86_400,
                "message": format!("last backup is {} day(s) old", (t - ts) / 86_400)})),
            _ => {}
        }
    }

    let mut stats = servers::collect_stats().await;
    servers::enrich_stats(&pool, &mut stats).await;
    let services = servers::services_json(&state).await;
    let (online_users, active_connections) = telemetry::online_counts(&pool, &ctx).await;
    let last_ingest_at = telemetry::last_ingest_at(&pool).await;
    let ingest_stale = telemetry::ingest_is_stale(last_ingest_at, t);
    let token_configured = telemetry::token_configured(&pool).await;
    let agent_state = telemetry::agent_state(last_ingest_at, token_configured, t);
    if ingest_stale && ctx.is_full() {
        alerts.push(json!({"type": "telemetry_stale",
            "agent_state": agent_state,
            "last_ingest_at": last_ingest_at,
            "message": telemetry::agent_state_message(
                agent_state, last_ingest_at.map(|l| (t - l).max(0)))}));
    }
    // Host alerts (disk/RAM/TLS/core) only for non-operator roles;
    // operators get their scoped user alerts + online counts.
    if !ctx.is_operator() {
        let disk_pct = stats["disk"]["used_percent"].as_f64().unwrap_or(0.0);
        if disk_pct >= 90.0 {
            alerts.push(json!({"type": "disk_full", "used_percent": disk_pct,
                "message": format!("disk is {disk_pct:.0}% full")}));
        }
        let ram_pct = stats["memory"]["used_percent"].as_f64().unwrap_or(0.0);
        if ram_pct >= 90.0 {
            alerts.push(json!({"type": "ram_full", "used_percent": ram_pct,
                "message": format!("memory is {ram_pct:.0}% used")}));
        }
        match stats["tls"]["status"].as_str() {
            Some("expired") => alerts.push(json!({"type": "tls_expired",
                "days_left": stats["tls"]["days_left"],
                "message": "TLS certificate has expired"})),
            Some("expiring") => alerts.push(json!({"type": "tls_expiring",
                "days_left": stats["tls"]["days_left"],
                "message": format!("TLS certificate expires in {} day(s)",
                    stats["tls"]["days_left"].as_i64().unwrap_or(0))})),
            _ => {}
        }
        // Core service down: only from a real persisted health-check
        // probe result (diag_*), never assumed.
        if ctx.is_full() {
            let map = settings::get_all(&pool).await;
            for svc in &services {
                let proto = svc["id"].as_str().unwrap_or("");
                if svc["enabled"].as_bool() == Some(true)
                    && map.get(&format!("diag_{proto}_status")).map(|v| v.as_str()) == Some("data_disruption") || map.get(&format!("diag_{proto}_status")).map(|v| v.as_str()) == Some("unreachable") {
                    alerts.push(json!({"type": "core_service_down", "protocol": proto,
                        "last_checked": map.get(&format!("diag_{proto}_last_checked"))
                            .and_then(|v| v.parse::<i64>().ok()),
                        "message": format!("{proto} was offline at the last health check")}));
                }
            }
        }
    }
    Ok(Json(json!({
        "generated_at": t,
        "last_ingest_at": last_ingest_at,
        "ingest_stale": ingest_stale,
        "agent_state": agent_state,
        "telemetry_token_configured": token_configured,
        "ingest_age_seconds": last_ingest_at.map(|l| (t - l).max(0)),
        "role": ctx.role,
        "users": {"total": total, "active": active, "enabled": enabled,
                  "disabled": disabled, "expired": expired, "not_started": not_started,
                  "volume_exceeded": volume_exceeded,
                  "online": online_users, "online_users": online_users,
                  "active_connections": active_connections},
        "online_users": online_users,
        "active_connections": active_connections,
        "network": stats["network"],
        "tls": if ctx.is_operator() { json!(null) } else { stats["tls"].clone() },
        "traffic": {"upload_bytes": up, "download_bytes": down,
                    "total_bytes": up + down, "used_bytes": up + down,
                    "limit_bytes": limit_bytes, "remaining_bytes": remaining_bytes},
        "system": servers::system_json(&stats),
        "services": services.clone(),
        "protocols": services,
        "traffic_daily": traffic_daily,
        "alerts": alerts,
        "backups": backups,
        "recent_events": events.iter().map(|r| {
            let detail: String = r.get("detail");
            let target: String = r.get("target");
            json!({
                "id": r.get::<i64,_>("id"),
                "type": r.get::<String,_>("action"),
                "action": r.get::<String,_>("action"),
                "target": target,
                "message": if detail.is_empty() { target.clone() } else { detail.clone() },
                "detail": detail,
                "created_at": r.get::<i64,_>("created_at"),
            })
        }).collect::<Vec<_>>(),
        "server": stats,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn date_conversion() {
        assert_eq!(date_string(0), "1970-01-01");
        assert_eq!(date_string(1_893_542_400), "2030-01-02");
        assert_eq!(date_string(1_735_689_600), "2025-01-01");
        assert_eq!(date_string(951_782_400), "2000-02-29"); // leap day
    }
}
