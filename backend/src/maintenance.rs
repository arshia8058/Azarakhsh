//! Stage 6 maintenance job: scheduled backups (+retention pruning),
//! old-data cleanup, expiry/volume warning scan with dedupe markers,
//! and disk/RAM/core alerts. Callable via API (`POST
//! /api/settings/maintenance`, owner/admin) and run hourly in-process
//! from `serve` (lightweight: a few indexed queries + at most one
//! backup copy when due). No external cron/systemd timer required.
//!
//! Scheduling contract (do not regress): the FIRST pass runs
//! `FIRST_PASS_DELAY_SECS` after `serve` starts — promptly after an
//! upgrade/restart, never gated on the backup interval or on
//! `backup_last_run_at` — then one pass per `PASS_INTERVAL_SECS`.
//! Expiry/volume auto-disable runs on EVERY pass, including when the
//! scheduled backup is disabled (its default) or not due; only the
//! backup copy itself is gated by `backup_schedule_enabled` +
//! `backup_interval_hours`. Every completed pass stamps
//! `maintenance_last_run_at` and logs a one-line summary of the whole
//! pass, so a disabled backup (`backup_ran=false
//! backup_reason=disabled backup_last_run_at=0`) can no longer be
//! misread as "maintenance never ran". A panicking pass is caught by
//! the supervisor and the hourly loop continues (still one pass per
//! interval — no retry hammering on weak servers).
use crate::{audit, auth::AdminCtx, backup, dashboard, now, servers, settings,
            telegram, users, ApiResult, AppState};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

/// Delay before the first pass after `serve` starts: long enough for
/// startup/migrations to settle on a weak VPS, short enough that an
/// upgrade enforces expiry/volume within about a minute instead of
/// waiting out a backup interval.
pub const FIRST_PASS_DELAY_SECS: u64 = 60;
/// Steady-state cadence: one pass per hour.
pub const PASS_INTERVAL_SECS: u64 = 3600;

/// Pure due-check for the scheduled backup.
pub fn backup_due(enabled: bool, interval_hours: i64, last_run_at: i64, at: i64) -> bool {
    if !enabled { return false; }
    if last_run_at <= 0 { return true; }
    at - last_run_at >= interval_hours.max(1) * 3600
}

/// Pure warning classification for one user (expiry <3d, volume >90%).
pub fn user_warnings(enabled: bool, expires_at: Option<i64>, volume_limit: i64,
                     used: i64, at: i64) -> Vec<&'static str> {
    let mut out = vec![];
    if !enabled { return out; }
    if let Some(exp) = expires_at {
        if exp > at && exp - at < 3 * 86_400 { out.push("expiry"); }
    }
    if volume_limit > 0 && used * 100 > volume_limit * 90 {
        out.push("volume");
    }
    out
}

async fn run_scheduled_backup(state: &AppState, force: bool) -> Value {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    let enabled = map.get("backup_schedule_enabled")
        .map(|v| v == "1" || v == "true").unwrap_or(false);
    let interval = map.get("backup_interval_hours")
        .and_then(|v| v.parse::<i64>().ok()).unwrap_or(24);
    let retention = map.get("backup_retention_count")
        .and_then(|v| v.parse::<i64>().ok()).unwrap_or(7);
    let last_run = map.get("backup_last_run_at")
        .and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    if !force && !backup_due(enabled, interval, last_run, now()) {
        return json!({"ran": false, "reason": if enabled { "not_due" } else { "disabled" },
                      "last_run_at": last_run, "interval_hours": interval});
    }
    // History row first so the backup contains its own record.
    let filename = backup::new_backup_filename();
    let created_at = now();
    let id = match sqlx::query(
        "INSERT INTO backups(filename,created_at,kind) VALUES(?,?,'scheduled')")
        .bind(&filename).bind(created_at).execute(&pool).await {
        Ok(r) => r.last_insert_rowid(),
        Err(e) => return json!({"ran": false, "error": e.to_string()}),
    };
    match backup::create_backup_named(&pool, &state.db_path, &state.backup_dir, &filename).await {
        Ok((filename, size, sha)) => {
            let encrypted = crate::secrets::backup_encryption_configured();
            let _ = sqlx::query(
                "UPDATE backups SET size_bytes=?,sha256=?,encrypted=? WHERE id=?")
                .bind(size).bind(&sha).bind(encrypted as i64).bind(id)
                .execute(&pool).await;
            let _ = settings::set(&pool, "backup_last_run_at", &created_at.to_string()).await;
            let pruned = backup::prune_scheduled_backups(&pool, &state.backup_dir, retention)
                .await.unwrap_or(0);
            audit::log(&pool, None, "backup.scheduled", &filename,
                       &format!("pruned={pruned}")).await;
            telegram::notify_event(state, "backup",
                format!("💾 بکاپ خودکار ساخته شد: {filename}")).await;
            json!({"ran": true, "id": id, "filename": filename, "size_bytes": size,
                   "encrypted": encrypted, "pruned": pruned, "retention_count": retention})
        }
        Err(e) => {
            let _ = sqlx::query("DELETE FROM backups WHERE id=?").bind(id).execute(&pool).await;
            audit::log(&pool, None, "backup.scheduled_failed", &filename, &e.1).await;
            telegram::notify_event(state, "backup",
                format!("⚠️ بکاپ خودکار ناموفق بود: {}", e.1)).await;
            json!({"ran": false, "error": e.1})
        }
    }
}

/// Prune old rows by retention days (0 = keep forever, no-op).
/// Covers audit, user/telemetry events, resource samples, ended
/// connections, login attempts, traffic_daily, expired sessions and
/// stale notification dedupe markers.
pub async fn prune_old_data(pool: &SqlitePool, retention_days: i64, at: i64)
    -> ApiResult<Value>
{
    if retention_days <= 0 {
        return Ok(json!({"retention_days": retention_days, "skipped": true, "deleted": {}}));
    }
    let cutoff = at - retention_days * 86_400;
    let mut deleted = serde_json::Map::new();
    for (name, sql) in [
        ("audit_log", "DELETE FROM audit_log WHERE created_at<?"),
        ("user_events", "DELETE FROM user_events WHERE created_at<?"),
        ("telemetry_events", "DELETE FROM telemetry_events WHERE created_at<?"),
        ("resource_samples", "DELETE FROM resource_samples WHERE sampled_at<?"),
        ("connections", "DELETE FROM connections WHERE ended_at IS NOT NULL AND ended_at<?"),
        ("login_attempts", "DELETE FROM login_attempts WHERE created_at<?"),
        ("sessions", "DELETE FROM sessions WHERE expires_at<?"),
    ] {
        let n = sqlx::query(sql).bind(cutoff).execute(pool).await
            .map(|r| r.rows_affected() as i64).unwrap_or(0);
        deleted.insert(name.to_string(), json!(n));
    }
    let day_cutoff = dashboard::date_string(cutoff);
    let n = sqlx::query("DELETE FROM traffic_daily WHERE day<?")
        .bind(&day_cutoff).execute(pool).await
        .map(|r| r.rows_affected() as i64).unwrap_or(0);
    deleted.insert("traffic_daily".to_string(), json!(n));
    // Dedupe markers store their creation timestamp as the value.
    let markers = sqlx::query(
        "SELECT key,value FROM settings WHERE key LIKE 'notify_marker_%'")
        .fetch_all(pool).await.unwrap_or_default();
    let mut marker_deleted = 0i64;
    for r in &markers {
        let ts: i64 = r.get::<String, _>("value").parse().unwrap_or(0);
        if ts > 0 && ts < cutoff {
            if sqlx::query("DELETE FROM settings WHERE key=?")
                .bind(r.get::<String, _>("key")).execute(pool).await.is_ok() {
                marker_deleted += 1;
            }
        }
    }
    deleted.insert("notify_markers".to_string(), json!(marker_deleted));
    Ok(json!({"retention_days": retention_days, "cutoff": cutoff, "deleted": deleted}))
}

/// Expiry (<3 days) / volume (>90%) warning scan. Dedupe markers in
/// settings (`notify_marker_<event>_<user_id>_<basis>`) ensure one
/// notification per expiry date / volume limit; extending a user or
/// adding volume changes the basis and re-arms the warning.
async fn warning_scan(state: &AppState) -> Value {
    let pool = state.pool().await;
    let at = now();
    let rows = sqlx::query(
        "SELECT id,username,enabled,expires_at,volume_limit_bytes, \
                upload_bytes+download_bytes AS used FROM users WHERE enabled=1")
        .fetch_all(&pool).await.unwrap_or_default();
    let mut sent = vec![];
    let mut deduped = 0i64;
    for r in &rows {
        let id: i64 = r.get("id");
        let username: String = r.get("username");
        let expires: Option<i64> = r.get("expires_at");
        let limit: i64 = r.get("volume_limit_bytes");
        let used: i64 = r.get("used");
        for event in user_warnings(true, expires, limit, used, at) {
            let basis = if event == "expiry" { expires.unwrap_or(0) } else { limit };
            let marker = format!("notify_marker_{event}_{id}_{basis}");
            if !settings::get(&pool, &marker).await.is_empty() {
                deduped += 1;
                continue;
            }
            let text = if event == "expiry" {
                let days = ((expires.unwrap_or(at) - at) as f64 / 86_400.0).ceil() as i64;
                format!("⏳ اشتراک {username} تا {days} روز دیگر منقضی می‌شود")
            } else {
                let pct = if limit > 0 { used * 100 / limit } else { 0 };
                format!("📊 حجم اشتراک {username} به {pct}٪ رسیده است")
            };
            if telegram::notify_event(state, event, text).await {
                let _ = settings::set(&pool, &marker, &at.to_string()).await;
                sent.push(json!({"user_id": id, "username": username, "event": event}));
            }
        }
    }
    json!({"warnings": sent, "deduped": deduped})
}

/// Disk/RAM >=90% and core-offline (from the persisted real health
/// check) alerts, deduped once per day per condition.
async fn resource_alerts(state: &AppState) -> Value {
    let pool = state.pool().await;
    let stats = servers::collect_stats().await;
    let day = dashboard::date_string(now());
    let mut sent = vec![];
    let disk_pct = stats["disk"]["used_percent"].as_f64().unwrap_or(0.0);
    let ram_pct = stats["memory"]["used_percent"].as_f64().unwrap_or(0.0);
    for (event, pct, label) in [("disk", disk_pct, "دیسک"), ("ram", ram_pct, "حافظه")] {
        if pct >= 90.0 {
            let marker = format!("notify_marker_{event}_{day}");
            if settings::get(&pool, &marker).await.is_empty()
                && telegram::notify_event(state, event,
                    format!("⚠️ {label} سرور {pct:.0}٪ پر است")).await {
                let _ = settings::set(&pool, &marker, &now().to_string()).await;
                sent.push(json!({"event": event, "used_percent": pct}));
            }
        }
    }
    let map = settings::get_all(&pool).await;
    for proto in crate::protocols::PROTOCOLS {
        if map.get(&format!("diag_{proto}_status")).map(|v| v.as_str()) == Some("data_disruption") {
            let marker = format!("notify_marker_core_{proto}_{day}");
            if settings::get(&pool, &marker).await.is_empty()
                && telegram::notify_event(state, "core",
                    format!("⚠️ هسته {proto} در آخرین بررسی سلامت آفلاین بود")).await {
                let _ = settings::set(&pool, &marker, &now().to_string()).await;
                sent.push(json!({"event": "core", "protocol": proto}));
            }
        }
    }
    json!({"alerts": sent, "disk_used_percent": disk_pct, "ram_used_percent": ram_pct})
}

/// Full maintenance pass. `force_backup` runs the scheduled backup
/// even when disabled/not due (manual "run now" from the panel).
pub async fn run_maintenance(state: &AppState, force_backup: bool) -> Value {
    let pool = state.pool().await;
    // Auto-disable expired / volume-exceeded users first: this is the
    // hourly enforcement that drops them from core configs (WG peers,
    // inbound users) on the next sync. Warnings alone left them
    // connected indefinitely.
    let users_disabled = users::auto_disable_expired_volume(&pool, None, now())
        .await.unwrap_or_else(|e| json!({"error": e.1}));
    if users_disabled["disabled"].as_i64().unwrap_or(0) > 0 {
        audit::log(&pool, None, "user.maintenance_auto", "",
            &format!("disabled {} (expired {}, volume_exceeded {})",
                     users_disabled["disabled"], users_disabled["expired"],
                     users_disabled["volume_exceeded"])).await;
    }
    let backup = run_scheduled_backup(state, force_backup).await;
    let retention_days = settings::get(&pool, "data_retention_days").await
        .parse::<i64>().unwrap_or(90);
    let cleanup = prune_old_data(&pool, retention_days, now()).await
        .unwrap_or_else(|e| json!({"error": e.1}));
    let warnings = warning_scan(state).await;
    let resources = resource_alerts(state).await;
    // Country auto-detection: unknown/weekly refresh, manual
    // override respected, attempts throttled (see geo.rs). Without
    // this the cached country only ever changed when an admin
    // pressed detect — a moved server kept the old flag forever.
    let geo = crate::geo::auto_detect_if_due(&pool).await;
    // Stamp every completed pass (even with the backup disabled/not
    // due) so operators and the settings API can prove enforcement
    // ran; `backup_last_run_at` alone staying 0 proved nothing.
    let ran_at = now();
    let _ = settings::set(&pool, "maintenance_last_run_at", &ran_at.to_string()).await;
    json!({"users_disabled": users_disabled, "backup": backup,
           "cleanup": cleanup, "warnings": warnings,
           "resources": resources, "geo": geo, "ran_at": ran_at})
}

/// One-line summary of a WHOLE pass for the hourly log. The old log
/// printed only `report["backup"]` under a "maintenance pass" label,
/// so the default-disabled scheduled backup made every hourly pass
/// look like maintenance itself never ran (`ran:false`,
/// `last_run_at:0`, `interval_hours:24` are backup fields).
pub fn pass_log_line(report: &Value) -> String {
    let d = &report["users_disabled"];
    let b = &report["backup"];
    let backup_reason = b["reason"].as_str()
        .or_else(|| if b["ran"].as_bool() == Some(true) { Some("ran") } else { None })
        .unwrap_or("error");
    format!(
        "maintenance pass ran_at={} users_disabled={} (expired={} \
         volume_exceeded={}) backup_ran={} backup_reason={} \
         backup_last_run_at={} backup_interval_hours={} warnings={}",
        report["ran_at"].as_i64().unwrap_or(0),
        d["disabled"].as_i64().unwrap_or(0),
        d["expired"].as_i64().unwrap_or(0),
        d["volume_exceeded"].as_i64().unwrap_or(0),
        b["ran"].as_bool().unwrap_or(false),
        backup_reason,
        b["last_run_at"].as_i64().unwrap_or(0),
        b["interval_hours"].as_i64().unwrap_or(0),
        report["warnings"]["warnings"].as_array().map(|a| a.len()).unwrap_or(0),
    )
}

/// Run one pass in a child task so a panic in any sub-step cannot
/// kill the hourly loop for the rest of the process lifetime
/// (previously one panic silently ended expiry/volume enforcement
/// until the next restart). `Err` carries the join error text.
pub async fn supervised_pass<F>(pass: F) -> Result<Value, String>
where
    F: std::future::Future<Output = Value> + Send + 'static,
{
    tokio::spawn(pass).await.map_err(|e| e.to_string())
}

/// Hourly in-process loop started by `serve`. First pass
/// `FIRST_PASS_DELAY_SECS` after startup (prompt enforcement after
/// an upgrade/restart, independent of the backup schedule), then
/// hourly; each pass is cheap when nothing is due and a panicking
/// pass is logged and survived, never retried in a tight loop.
/// Never runs a proxy/core — panel maintenance only.
pub fn spawn_hourly(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(FIRST_PASS_DELAY_SECS)).await;
        loop {
            let pass_state = state.clone();
            match supervised_pass(async move { run_maintenance(&pass_state, false).await }).await {
                Ok(report) => tracing::info!("{}", pass_log_line(&report)),
                Err(e) => tracing::error!(
                    "maintenance pass failed ({e}); hourly loop continues, \
                     next pass in {PASS_INTERVAL_SECS}s"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(PASS_INTERVAL_SECS)).await;
        }
    });
}

#[derive(Deserialize, Default)]
pub struct MaintenanceBody {
    pub force_backup: Option<bool>,
}

/// POST /api/settings/maintenance — owner/admin "run maintenance now".
pub async fn run_now(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                     body: Option<Json<MaintenanceBody>>) -> ApiResult<Json<Value>> {
    if !ctx.is_full() {
        return Err(crate::ApiError::forbidden("maintenance is owner/admin only"));
    }
    let force = body.and_then(|b| b.0.force_backup).unwrap_or(false);
    let report = run_maintenance(&state, force).await;
    let pool = state.pool().await;
    audit::log(&pool, Some(ctx.admin_id), "settings.maintenance", "",
               &format!("force_backup={force}")).await;
    Ok(Json(report))
}

#[derive(Deserialize, Default)]
pub struct CleanupBody {
    pub retention_days: Option<i64>,
}

/// POST /api/settings/cleanup — owner/admin old-data cleanup.
pub async fn cleanup(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                     body: Option<Json<CleanupBody>>) -> ApiResult<Json<Value>> {
    if !ctx.is_full() {
        return Err(crate::ApiError::forbidden("cleanup is owner/admin only"));
    }
    let pool = state.pool().await;
    let retention = match body.and_then(|b| b.0.retention_days) {
        Some(v) => {
            if !(0..=3650).contains(&v) {
                return Err(crate::ApiError::bad("retention_days out of range"));
            }
            v
        }
        None => settings::get(&pool, "data_retention_days").await
            .parse::<i64>().unwrap_or(90),
    };
    let report = prune_old_data(&pool, retention, now()).await?;
    audit::log(&pool, Some(ctx.admin_id), "settings.cleanup", "",
               &report.to_string()).await;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_due_logic() {
        assert!(!backup_due(false, 24, 0, 1_000_000));
        assert!(backup_due(true, 24, 0, 1_000_000));
        assert!(!backup_due(true, 24, 1_000_000, 1_000_000 + 3600));
        assert!(backup_due(true, 24, 1_000_000, 1_000_000 + 24 * 3600));
        assert!(backup_due(true, 1, 1_000_000, 1_000_000 + 3600));
    }

    #[test]
    fn warning_classification() {
        let at = 1_000_000;
        assert_eq!(user_warnings(true, Some(at + 2 * 86_400), 0, 0, at), ["expiry"]);
        assert!(user_warnings(true, Some(at + 10 * 86_400), 0, 0, at).is_empty());
        assert!(user_warnings(true, Some(at - 10), 0, 0, at).is_empty()); // already expired
        assert_eq!(user_warnings(true, None, 100, 91, at), ["volume"]);
        assert!(user_warnings(true, None, 100, 90, at).is_empty());
        assert!(user_warnings(false, Some(at + 86_400), 100, 99, at).is_empty());
        assert_eq!(user_warnings(true, Some(at + 86_400), 100, 99, at).len(), 2);
    }

    #[test]
    fn first_pass_is_prompt_not_backup_interval() {
        // Regression: the first pass after serve/upgrade must not
        // wait out the 24h backup interval, but also must not fire
        // during startup on a weak VPS.
        assert!((10..=300).contains(&FIRST_PASS_DELAY_SECS));
        assert_eq!(PASS_INTERVAL_SECS, 3600);
        assert!(FIRST_PASS_DELAY_SECS < PASS_INTERVAL_SECS);
    }

    #[test]
    fn pass_log_line_distinguishes_disabled_backup_from_no_pass() {
        // The live-log shape that was misread as "maintenance never
        // ran": backup disabled (default), last backup run 0.
        let report = json!({
            "ran_at": 1_700_000_000,
            "users_disabled": {"disabled": 2, "expired": 1, "volume_exceeded": 1},
            "backup": {"ran": false, "reason": "disabled",
                       "last_run_at": 0, "interval_hours": 24},
            "warnings": {"warnings": [], "deduped": 0},
        });
        let line = pass_log_line(&report);
        assert!(line.contains("maintenance pass ran_at=1700000000"), "{line}");
        assert!(line.contains("users_disabled=2"), "{line}");
        assert!(line.contains("backup_ran=false"), "{line}");
        assert!(line.contains("backup_reason=disabled"), "{line}");
        assert!(line.contains("backup_last_run_at=0"), "{line}");
    }

    #[tokio::test]
    async fn supervised_pass_survives_panic() {
        // One panicking pass must not kill hourly enforcement.
        let err = supervised_pass(async { panic!("boom") }).await;
        assert!(err.is_err());
        let ok = supervised_pass(async { json!({"ran_at": 1}) }).await.unwrap();
        assert_eq!(ok["ran_at"], 1);
    }

    #[tokio::test]
    async fn pass_enforces_and_stamps_even_with_backup_disabled() {
        // Regression for the live report (interval_hours:24,
        // last_run_at:0, ran:false every pass): those are BACKUP
        // fields with the schedule at its disabled default. The
        // pass itself must still auto-disable expired/volume users
        // and stamp maintenance_last_run_at as proof it ran.
        let dir = std::env::temp_dir().join(format!(
            "vireon-maint-test-{}-{}", std::process::id(), crate::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let state = crate::make_state(dir.join("test.db"), dir.join("backups"))
            .await.unwrap();
        let pool = state.pool().await;
        // Defaults exactly as live: backup schedule off, never run.
        assert_eq!(settings::get(&pool, "backup_schedule_enabled").await, "0");
        assert_eq!(settings::get(&pool, "backup_last_run_at").await, "0");
        let at = now();
        sqlx::query("INSERT INTO users(username,enabled,expires_at,created_at,updated_at) \
                     VALUES('expired-user',1,?,?,?)")
            .bind(at - 10).bind(at).bind(at).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users(username,enabled,volume_limit_bytes,upload_bytes,\
                     created_at,updated_at) VALUES('volume-user',1,100,100,?,?)")
            .bind(at).bind(at).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users(username,enabled,expires_at,created_at,updated_at) \
                     VALUES('active-user',1,?,?,?)")
            .bind(at + 86_400).bind(at).bind(at).execute(&pool).await.unwrap();

        let report = run_maintenance(&state, false).await;
        assert_eq!(report["backup"]["ran"], false);
        assert_eq!(report["backup"]["reason"], "disabled");
        assert_eq!(report["users_disabled"]["disabled"], 2);
        assert_eq!(report["users_disabled"]["expired"], 1);
        assert_eq!(report["users_disabled"]["volume_exceeded"], 1);
        let enabled: Vec<(String, i64)> = sqlx::query_as(
            "SELECT username,enabled FROM users ORDER BY username")
            .fetch_all(&pool).await.unwrap();
        assert_eq!(enabled, vec![
            ("active-user".to_string(), 1),
            ("expired-user".to_string(), 0),
            ("volume-user".to_string(), 0),
        ]);
        // Proof-of-pass stamp set; backup stamp honestly untouched.
        let stamp: i64 = settings::get(&pool, "maintenance_last_run_at").await
            .parse().unwrap_or(0);
        assert!(stamp >= at, "maintenance_last_run_at={stamp} at={at}");
        assert_eq!(report["ran_at"].as_i64().unwrap(), stamp);
        assert_eq!(settings::get(&pool, "backup_last_run_at").await, "0");
        // Idempotent: a second pass disables nobody new.
        let report2 = run_maintenance(&state, false).await;
        assert_eq!(report2["users_disabled"]["disabled"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
