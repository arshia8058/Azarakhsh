//! Stage 3 — core telemetry ingestion (mock-first, honest).
//!
//! A core agent (sing-box/xray sidecar, see docs/TELEMETRY.md) POSTs
//! connection snapshots with deltas. The panel never invents app/device/
//! country: those fields stay null unless the agent supplies them.
//! Disconnect is a *request*: it takes effect only when the agent acts
//! on the disconnect list returned by ingest and acks it.
//!
//! Block / disable / disconnect semantics (documented contract):
//! - **Block** is a lifecycle state (expired, volume_exceeded,
//!   not_started): the user may not use the service while it lasts.
//!   Live connections are enqueued for disconnect with that reason;
//!   if the block lifts (extend, add-volume, reset usage, start time
//!   reached) a still-pending block disconnect is cancelled.
//! - **Disable** is an admin switch (`enabled=0`): same enqueue with
//!   reason `disabled`; re-enabling cancels a pending disable/block
//!   disconnect that the agent has not acked yet.
//! - **Disconnect** targets one live connection
//!   (`admin_requested`): it is NOT cancelled by re-enabling the user.
//! - **Delete** removes the user and leaves a tombstone: live
//!   connections stay listed (username snapshot) with a pending
//!   `user_deleted` disconnect until the agent acks, and the tombstone
//!   itself is reported on every ingest until acked.
//! Disconnect lifecycle per connection: `none -> pending -> acked`,
//! or `pending -> failed` when the agent reports it could not close
//! the connection (it stays in the disconnect list for retry).
use crate::{audit, auth::AdminCtx, begin_immediate, dashboard::date_string, now,
            random_hex, settings, sha256_hex, users, ApiError, ApiResult, AppState};
use axum::{extract::{Path, Query, State}, http::HeaderMap, Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::{HashMap, HashSet};

pub const ONLINE_WINDOW_SECS: i64 = 120;
/// Ingest is stale when the agent has not reported for this long
/// (agents report every ~15-30s; online window is 120s).
pub const INGEST_STALE_SECS: i64 = 180;

pub fn ingest_is_stale(last_ingest_at: Option<i64>, at: i64) -> bool {
    match last_ingest_at {
        None => true,
        Some(last) => at - last > INGEST_STALE_SECS,
    }
}

pub async fn last_ingest_at(pool: &SqlitePool) -> Option<i64> {
    settings::get(pool, LAST_INGEST_KEY).await.parse().ok()
}

pub async fn token_configured(pool: &SqlitePool) -> bool {
    !settings::get(pool, TOKEN_HASH_KEY).await.is_empty()
}

/// Honest cause behind `ingest_stale`. "Stale" alone was misread as
/// "the cores are outdated": in the Altare layout nothing launches
/// the agent (no systemd; the startup command must start it), so the
/// common case is never-reported, which is a wiring problem, not old
/// cores and not old data.
/// - `not_setup`: no ingest token was ever created, so no agent can
///   report (agent not launched / token step skipped).
/// - `never_reported`: token exists but no report ever arrived
///   (agent process down, wrong panel URL/token, or not started).
/// - `stale`: reported before, silent for > INGEST_STALE_SECS.
/// - `fresh`: reporting normally.
pub fn agent_state(last_ingest_at: Option<i64>, token_configured: bool, at: i64)
    -> &'static str
{
    match last_ingest_at {
        None if !token_configured => "not_setup",
        None => "never_reported",
        Some(last) if at - last > INGEST_STALE_SECS => "stale",
        Some(_) => "fresh",
    }
}

/// Operator-facing explanation for an agent_state (dashboard alert).
pub fn agent_state_message(state: &str, age_seconds: Option<i64>) -> String {
    match state {
        "not_setup" => "telemetry agent is not set up: no ingest token exists, \
            so no agent can report (online users/traffic counting need the \
            agent running next to the core; this does not mean the cores \
            are outdated)".to_string(),
        "never_reported" => "telemetry token exists but the agent has never \
            reported: check the agent process is actually launched (on \
            Altare the startup command must start it), its panel URL and \
            token file".to_string(),
        "stale" => format!(
            "telemetry agent stopped reporting (last report {}s ago; agents \
             report every ~20s): check the agent process, not the cores",
            age_seconds.unwrap_or(0)),
        _ => "telemetry agent is reporting".to_string(),
    }
}

/// Freshness fields shared by dashboard/users/connections responses.
pub async fn freshness_json(pool: &SqlitePool) -> Value {
    let at = now();
    let last = last_ingest_at(pool).await;
    let configured = token_configured(pool).await;
    json!({"generated_at": at, "last_ingest_at": last,
           "ingest_stale": ingest_is_stale(last, at),
           "ingest_age_seconds": last.map(|l| (at - l).max(0)),
           "agent_state": agent_state(last, configured, at),
           "telemetry_token_configured": configured})
}

/// Online = seen inside the window, allowing only small clock skew.
/// A future last_seen (agent clock ahead) must not pin a user online.
pub fn is_online_at(last_seen: i64, at: i64) -> bool {
    (-30..=ONLINE_WINDOW_SECS).contains(&(at - last_seen))
}
const TOKEN_HASH_KEY: &str = "telemetry_ingest_token_hash";
const LAST_INGEST_KEY: &str = "telemetry_last_ingest_at";
const ENFORCEMENT_KEY: &str = "speed_enforcement_report";
/// Agent enforcement report older than this is stale -> "unknown".
pub const ENFORCEMENT_FRESH_SECS: i64 = 300;
const MAX_DELTA: i64 = 10 * 1024 * 1024 * 1024 * 1024; // 10 TiB per report

/// Constant-time equality for equal-length inputs (hash comparison).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}

async fn verify_ingest_token(pool: &SqlitePool, headers: &HeaderMap) -> ApiResult<()> {
    let stored = settings::get(pool, TOKEN_HASH_KEY).await;
    let provided = headers.get("x-vireon-ingest-token")
        .and_then(|v| v.to_str().ok()).unwrap_or("");
    if stored.is_empty() || provided.is_empty()
        || !ct_eq(sha256_hex(provided.as_bytes()).as_bytes(), stored.as_bytes()) {
        return Err(ApiError::unauthorized());
    }
    Ok(())
}

/// POST /api/telemetry/token/rotate — owner/admin. Token shown once;
/// only its SHA-256 hash is stored.
pub async fn rotate_token(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_full() { return Err(ApiError::forbidden("owner/admin only")); }
    let pool = state.pool().await;
    let token = random_hex(32);
    settings::set(&pool, TOKEN_HASH_KEY, &sha256_hex(token.as_bytes())).await?;
    audit::log(&pool, Some(ctx.admin_id), "telemetry.token_rotate", "", "").await;
    audit::log_event(&pool, "WARN", "telemetry", "", "", &ctx.username,
        "ingest_token_rotated", "telemetry ingest token rotated", "").await;
    Ok(Json(json!({"token": token, "shown_once": true,
        "note": "store this token in the core agent now; it is not shown again"})))
}

/// GET /api/telemetry/status — owner/admin, never returns the token/hash.
pub async fn status(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_full() { return Err(ApiError::forbidden("owner/admin only")); }
    let pool = state.pool().await;
    let configured = !settings::get(&pool, TOKEN_HASH_KEY).await.is_empty();
    let last: Option<i64> = settings::get(&pool, LAST_INGEST_KEY).await.parse().ok();
    let enforcement: Value = serde_json::from_str(
        &settings::get(&pool, ENFORCEMENT_KEY).await).unwrap_or(json!(null));
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM connections \
         WHERE ended_at IS NULL AND disconnect_status IN ('pending','failed')")
        .fetch_one(&pool).await.unwrap_or(0);
    let failed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM connections \
         WHERE ended_at IS NULL AND disconnect_status='failed'")
        .fetch_one(&pool).await.unwrap_or(0);
    let tombstones: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_tombstones WHERE status='pending'")
        .fetch_one(&pool).await.unwrap_or(0);
    let at = now();
    Ok(Json(json!({"token_configured": configured, "last_ingest_at": last,
                   "generated_at": at,
                   "agent_state": agent_state(last, configured, at),
                   "ingest_stale": ingest_is_stale(last, at),
                   "ingest_age_seconds": last.map(|l| (at - l).max(0)),
                   "pending_disconnects": pending,
                   "failed_disconnects": failed,
                   "pending_tombstones": tombstones,
                   "online_window_seconds": ONLINE_WINDOW_SECS,
                   "speed_enforcement": enforcement})))
}

#[derive(Deserialize, Serialize, Default)]
pub struct IngestConn {
    pub external_id: String,
    pub username: String,
    #[serde(default)] pub ip: String,
    #[serde(default)] pub protocol: String,
    #[serde(default)] pub app: Option<String>,
    #[serde(default)] pub device: Option<String>,
    #[serde(default)] pub started_at: Option<i64>,
    #[serde(default)] pub last_seen_at: Option<i64>,
    #[serde(default)] pub upload_delta: i64,
    #[serde(default)] pub download_delta: i64,
    #[serde(default)] pub ended: bool,
}

#[derive(Deserialize, Default)]
pub struct IngestBody {
    /// Idempotency id for this report: replaying the same id with the
    /// same payload returns the stored outcome without re-applying
    /// byte deltas; the same id with a different payload is a 409.
    /// Agents must generate one id per report and reuse it verbatim
    /// when retrying an ambiguous failure.
    #[serde(default, alias = "idempotency_key")]
    pub report_id: Option<String>,
    #[serde(default, alias = "events")]
    pub connections: Vec<IngestConn>,
    /// Agent's honest speed-limit enforcement report:
    /// {mode, enforced_users[], unenforced_users[], detail}.
    #[serde(default)]
    pub enforcement: Option<Value>,
}

/// Pure: derive a user's speed-enforcement state from the agent report.
/// "unlimited" (no limit set) | "active" (agent enforces) |
/// "not_enforced" (agent says it cannot) | "unknown" (no fresh report).
pub fn speed_enforcement_state(up_kbps: i64, down_kbps: i64, username: &str,
                               report: &Value, at: i64) -> &'static str {
    if up_kbps <= 0 && down_kbps <= 0 { return "unlimited"; }
    let reported_at = report["reported_at"].as_i64().unwrap_or(0);
    if reported_at <= 0 || at - reported_at > ENFORCEMENT_FRESH_SECS {
        return "unknown";
    }
    let listed = |key: &str| report[key].as_array().is_some_and(|a|
        a.iter().any(|u| u.as_str() == Some(username)));
    if listed("enforced_users") { "active" }
    else if listed("unenforced_users") { "not_enforced" }
    else { "unknown" }
}

/// Sanitize + persist the agent enforcement report (bounded, strings only).
async fn store_enforcement_on<'c, E>(exec: E, raw: &Value, at: i64) -> ApiResult<()>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let names = |key: &str| -> Vec<String> {
        raw[key].as_array().map(|a| a.iter()
            .filter_map(|u| u.as_str().map(|x| x.chars().take(64).collect()))
            .take(5000).collect()).unwrap_or_default()
    };
    let mode = raw["mode"].as_str().unwrap_or("none").chars().take(32).collect::<String>();
    let detail = raw["detail"].as_str().unwrap_or("").chars().take(300).collect::<String>();
    let report = json!({"mode": mode, "detail": detail, "reported_at": at,
        "enforced_users": names("enforced_users"),
        "unenforced_users": names("unenforced_users")});
    sqlx::query(
        "INSERT INTO settings(key,value) VALUES(?,?) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(ENFORCEMENT_KEY).bind(report.to_string())
        .execute(exec).await?;
    Ok(())
}

/// Current per-user speed limits for the agent (enabled users only).
pub async fn speed_limits_on<'c, E>(exec: E) -> Vec<Value>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let rows = sqlx::query(
        "SELECT username,speed_limit_up_kbps,speed_limit_down_kbps FROM users \
         WHERE enabled=1 AND (speed_limit_up_kbps>0 OR speed_limit_down_kbps>0) \
         ORDER BY username").fetch_all(exec).await.unwrap_or_default();
    rows.iter().map(|r| json!({
        "username": r.get::<String, _>("username"),
        "up_kbps": r.get::<i64, _>("speed_limit_up_kbps"),
        "down_kbps": r.get::<i64, _>("speed_limit_down_kbps"),
    })).collect()
}

pub async fn speed_limits(pool: &SqlitePool) -> Vec<Value> {
    speed_limits_on(pool).await
}

fn clean_opt(v: &Option<String>) -> Option<String> {
    v.as_ref().map(|s| s.trim().chars().take(128).collect::<String>())
        .filter(|s| !s.is_empty())
}

/// Pure validation of one reported connection.
pub fn validate_conn(c: &IngestConn) -> Result<(), &'static str> {
    if c.external_id.trim().is_empty() || c.external_id.len() > 128 {
        return Err("invalid external_id");
    }
    if c.username.trim().is_empty() || c.username.len() > 64 {
        return Err("invalid username");
    }
    if !c.ip.trim().is_empty() && c.ip.trim().parse::<std::net::IpAddr>().is_err() {
        return Err("invalid ip");
    }
    if c.protocol.len() > 32 { return Err("invalid protocol"); }
    if !(0..=MAX_DELTA).contains(&c.upload_delta)
        || !(0..=MAX_DELTA).contains(&c.download_delta) {
        return Err("invalid delta");
    }
    Ok(())
}

/// Disconnect reason for a user row, or None when the user may stay
/// connected. Mirrors users::user_status precedence.
pub fn block_reason(enabled: bool, start_at: Option<i64>, expires_at: Option<i64>,
                    volume_limit: i64, used: i64, at: i64) -> Option<&'static str> {
    if !enabled { return Some("disabled"); }
    if matches!(start_at, Some(s) if s > at) { return Some("not_started"); }
    if matches!(expires_at, Some(e) if e > 0 && e <= at) { return Some("expired"); }
    if volume_limit > 0 && used >= volume_limit { return Some("volume_exceeded"); }
    None
}

/// Device key for the device limit: explicit device id when the agent
/// supplies one, else the source IP (documented approximation).
pub fn device_key(device: Option<&str>, ip: &str) -> String {
    match device.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => format!("dev:{d}"),
        None => format!("ip:{ip}"),
    }
}


/// Reasons that mean "the user may not be connected right now" and are
/// cancelled when the user becomes active again. `admin_requested`
/// (single-connection disconnect) and `user_deleted` are not.
pub const BLOCK_REASONS: [&str; 4] =
    ["disabled", "not_started", "expired", "volume_exceeded"];

/// Enqueue a disconnect for every live connection of a user.
/// Idempotent: an already-pending admin-requested disconnect keeps
/// its reason; a failed one goes back to pending for retry.
/// Returns how many live connections are now pending.
pub async fn enqueue_disconnect_on<'c, E>(exec: E, user_id: i64, reason: &str, at: i64)
    -> ApiResult<u64>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let res = sqlx::query(
        "UPDATE connections SET \
             disconnect_requested_at=COALESCE(disconnect_requested_at, ?), \
             status='disconnect_requested', disconnect_status='pending', \
             disconnect_reason=CASE \
                 WHEN disconnect_status='pending' AND disconnect_reason='admin_requested' \
                 THEN disconnect_reason ELSE ? END, \
             disconnect_failed_at=NULL \
         WHERE user_id=? AND ended_at IS NULL")
        .bind(at).bind(reason).bind(user_id)
        .execute(exec).await?;
    Ok(res.rows_affected())
}

/// Enqueue disconnects for tombstoned (deleted-user) connections,
/// matched by the username snapshot.
pub async fn enqueue_tombstone_disconnect_on<'c, E>(exec: E, username: &str, at: i64)
    -> ApiResult<u64>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let res = sqlx::query(
        "UPDATE connections SET tombstone=1, \
             user_deleted_at=COALESCE(user_deleted_at, ?), \
             disconnect_requested_at=COALESCE(disconnect_requested_at, ?), \
             status='disconnect_requested', disconnect_status='pending', \
             disconnect_reason='user_deleted', disconnect_failed_at=NULL \
         WHERE username=? COLLATE NOCASE AND ended_at IS NULL \
           AND (user_id IS NULL OR tombstone=1)")
        .bind(at).bind(at).bind(username)
        .execute(exec).await?;
    Ok(res.rows_affected())
}

/// Cancel pending/failed block-or-disable disconnects for a user who
/// is active again. Admin-requested and user-deleted disconnects are
/// deliberately not cancelled.
pub async fn cancel_block_disconnects_on<'c, E>(exec: E, user_id: i64) -> ApiResult<u64>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let res = sqlx::query(
        "UPDATE connections SET disconnect_status='none', disconnect_reason='', \
             disconnect_requested_at=NULL, disconnect_failed_at=NULL, \
             disconnect_last_error='', status='active' \
         WHERE user_id=? AND ended_at IS NULL \
           AND disconnect_status IN ('pending','failed') \
           AND disconnect_reason IN ('disabled','not_started','expired','volume_exceeded')")
        .bind(user_id).execute(exec).await?;
    Ok(res.rows_affected())
}

/// Record a deleted-user tombstone (inside the delete transaction).
pub async fn create_tombstone_on(exec: &mut sqlx::sqlite::SqliteConnection,
                                 username: &str,
                                 deleted_user_id: i64,
                                 owner_admin_id: Option<i64>, at: i64)
    -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO user_tombstones(username,deleted_user_id,deleted_at,status) \
         VALUES(?,?,?,'pending')")
        .bind(username).bind(deleted_user_id).bind(at)
        .execute(&mut *exec).await?;
    // Snapshot the owner + mark live connections before the user row
    // (and its FK) disappears.
    sqlx::query(
        "UPDATE connections SET tombstone=1, user_deleted_at=?, \
             owner_admin_id=COALESCE(owner_admin_id, ?), \
             disconnect_requested_at=COALESCE(disconnect_requested_at, ?), \
             status='disconnect_requested', disconnect_status='pending', \
             disconnect_reason='user_deleted', disconnect_failed_at=NULL \
         WHERE user_id=? AND ended_at IS NULL")
        .bind(at).bind(owner_admin_id).bind(at).bind(deleted_user_id)
        .execute(&mut *exec).await?;
    Ok(())
}

/// Pending tombstones for the ingest response.
pub async fn pending_tombstones_on<'c, E>(exec: E) -> ApiResult<Vec<Value>>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let rows = sqlx::query(
        "SELECT username,deleted_user_id,deleted_at FROM user_tombstones \
         WHERE status='pending' ORDER BY id")
        .fetch_all(exec).await?;
    Ok(rows.iter().map(|r| json!({
        "username": r.get::<String, _>("username"),
        "deleted_user_id": r.get::<Option<i64>, _>("deleted_user_id"),
        "deleted_at": r.get::<i64, _>("deleted_at"),
        "status": "pending",
    })).collect())
}

/// Ack tombstones whose live connections are all ended/acked.
/// Returns how many tombstones were acked by this sweep.
pub async fn ack_settled_tombstones_on<'c, E>(exec: E, at: i64) -> ApiResult<u64>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let res = sqlx::query(
        "UPDATE user_tombstones SET status='acked', acked_at=? \
         WHERE status='pending' \
           AND EXISTS (SELECT 1 FROM connections c \
                       WHERE c.username=user_tombstones.username COLLATE NOCASE \
                         AND c.tombstone=1) \
           AND NOT EXISTS (SELECT 1 FROM connections c \
                           WHERE c.username=user_tombstones.username COLLATE NOCASE \
                             AND c.tombstone=1 AND c.ended_at IS NULL)")
        .bind(at).execute(exec).await?;
    Ok(res.rows_affected())
}

pub fn validate_report_id(report_id: Option<&str>) -> ApiResult<Option<String>> {
    match report_id.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(id) if (8..=128).contains(&id.len())
            && id.chars().all(|c| c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | ':')) => Ok(Some(id.to_string())),
        Some(_) => Err(ApiError::bad(
            "report_id must be 8-128 chars of [A-Za-z0-9._:-]")),
    }
}

/// Compute the disconnect list over all not-ended connections.
/// Includes tombstoned (deleted-user) connections and pending/failed
/// enqueued disconnects even when the last report is stale — they
/// stay listed until acked. Device limit: newest devices (by latest
/// started_at) beyond the limit are excess; all their connections
/// are listed. Reason precedence: user_deleted > admin_requested >
/// disabled > not_started > expired > volume_exceeded > device_limit.
pub async fn disconnect_list_on<'c, E>(exec: E, at: i64) -> ApiResult<Vec<Value>>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let rows = sqlx::query(
        "SELECT c.id AS cid, c.external_id AS external_id, c.username AS username, \
                c.ip AS ip, c.device AS device, c.started_at AS started_at, \
                c.disconnect_requested_at AS disconnect_requested_at, \
                c.disconnect_status AS disconnect_status, \
                c.disconnect_reason AS disconnect_reason, \
                c.tombstone AS tombstone, \
                u.id AS uid, u.enabled AS enabled, u.start_at AS start_at, \
                u.expires_at AS expires_at, u.volume_limit_bytes AS volume_limit_bytes, \
                u.upload_bytes AS upload_bytes, u.download_bytes AS download_bytes, \
                u.device_limit AS device_limit \
         FROM connections c LEFT JOIN users u ON u.id=c.user_id \
         WHERE c.ended_at IS NULL \
           AND (c.last_seen_at>=? OR c.disconnect_requested_at IS NOT NULL \
                OR c.tombstone=1) \
         ORDER BY c.started_at ASC, c.id ASC")
        .bind(at - ONLINE_WINDOW_SECS)
        .fetch_all(exec).await?;
    // Device-limit excess per user (live users only).
    let mut excess: HashSet<i64> = HashSet::new();
    let mut by_user: HashMap<i64, (i64, Vec<&sqlx::sqlite::SqliteRow>)> = HashMap::new();
    for r in &rows {
        let limit: Option<i64> = r.get("device_limit");
        if let (Some(limit), Some(uid)) = (limit, r.get::<Option<i64>, _>("uid")) {
            if limit > 0 {
                by_user.entry(uid).or_insert((limit, vec![])).1.push(r);
            }
        }
    }
    for (_uid, (limit, conns)) in &by_user {
        let mut newest: HashMap<String, i64> = HashMap::new();
        for r in conns {
            let key = device_key(r.get::<Option<String>, _>("device").as_deref(),
                                 &r.get::<String, _>("ip"));
            let started: i64 = r.get("started_at");
            newest.entry(key).and_modify(|v| *v = (*v).max(started)).or_insert(started);
        }
        if (newest.len() as i64) > *limit {
            let mut devices: Vec<(String, i64)> = newest.into_iter().collect();
            devices.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let excess_keys: HashSet<String> = devices
                .into_iter().skip(*limit as usize).map(|(k, _)| k).collect();
            for r in conns {
                let key = device_key(r.get::<Option<String>, _>("device").as_deref(),
                                     &r.get::<String, _>("ip"));
                if excess_keys.contains(&key) { excess.insert(r.get::<i64, _>("cid")); }
            }
        }
    }
    let mut out = vec![];
    for r in &rows {
        let cid: i64 = r.get("cid");
        let stored_reason: String = r.get("disconnect_reason");
        let stored_status: String = r.get("disconnect_status");
        let reason: Option<String> =
            if r.get::<i64, _>("tombstone") != 0 || r.get::<Option<i64>, _>("uid").is_none() {
                Some("user_deleted".to_string())
            } else if stored_status == "pending" || stored_status == "failed" {
                if stored_reason == "admin_requested" {
                    Some(stored_reason.clone())
                } else if let Some(current) = block_reason(
                    r.get::<Option<i64>, _>("enabled").unwrap_or(0) != 0,
                    r.get("start_at"), r.get("expires_at"),
                    r.get::<Option<i64>, _>("volume_limit_bytes").unwrap_or(0),
                    r.get::<Option<i64>, _>("upload_bytes").unwrap_or(0)
                        + r.get::<Option<i64>, _>("download_bytes").unwrap_or(0), at) {
                    Some(current.to_string())
                } else if excess.contains(&cid) {
                    Some("device_limit".to_string())
                } else {
                    // Stale block disconnect: the block lifted before
                    // the agent acked; do not kill the connection.
                    None
                }
            } else if let Some(current) = block_reason(
                r.get::<Option<i64>, _>("enabled").unwrap_or(0) != 0,
                r.get("start_at"), r.get("expires_at"),
                r.get::<Option<i64>, _>("volume_limit_bytes").unwrap_or(0),
                r.get::<Option<i64>, _>("upload_bytes").unwrap_or(0)
                    + r.get::<Option<i64>, _>("download_bytes").unwrap_or(0), at) {
                Some(current.to_string())
            } else if excess.contains(&cid) {
                Some("device_limit".to_string())
            } else { None };
        if let Some(reason) = reason {
            out.push(json!({"connection_id": cid,
                            "external_id": r.get::<String, _>("external_id"),
                            "username": r.get::<String, _>("username"),
                            "reason": reason,
                            "disconnect_status":
                                if stored_status == "failed" { "failed" } else { "pending" }}));
        }
    }
    Ok(out)
}

pub async fn disconnect_list(pool: &SqlitePool, at: i64) -> ApiResult<Vec<Value>> {
    disconnect_list_on(pool, at).await
}

/// POST /api/telemetry/ingest — core-agent snapshot with byte deltas.
/// Deltas are applied exactly once per report: the agent must send
/// bytes since its previous report for that connection, never totals,
/// and must send a stable `report_id` so a retry after an ambiguous
/// failure is deduplicated instead of double-counted.
pub async fn ingest(State(state): State<AppState>, headers: HeaderMap,
                    Json(body): Json<IngestBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    verify_ingest_token(&pool, &headers).await?;
    if body.connections.len() > 5000 {
        return Err(ApiError::bad("too many connections in one report"));
    }
    let report_id = validate_report_id(body.report_id.as_deref())?;
    let payload_hash = sha256_hex(serde_json::json!({
        "connections": body.connections, "enforcement": body.enforcement,
    }).to_string().as_bytes());
    let at = now();
    let (mut accepted, mut rejected) = (0i64, 0i64);
    let mut rejected_usernames: Vec<String> = vec![];
    let mut duplicate = false;
    let mut tx = begin_immediate(&pool).await?;

    // Idempotency: same report_id + same payload = replay of an
    // already-applied report. Return the stored outcome with a fresh
    // disconnect list; never re-apply deltas. Same id, different
    // payload is a client bug -> 409.
    if let Some(rid) = &report_id {
        let prior = sqlx::query(
            "SELECT payload_hash,accepted,rejected,response_json FROM telemetry_reports \
             WHERE kind='ingest' AND report_id=?")
            .bind(rid).fetch_optional(&mut *tx).await?;
        if let Some(prior) = prior {
            if prior.get::<String, _>("payload_hash") != payload_hash {
                return Err(ApiError::conflict(
                    "report_id already used with a different payload"));
            }
            duplicate = true;
            accepted = prior.get("accepted");
            rejected = prior.get("rejected");
            let stored: Value = serde_json::from_str(
                &prior.get::<String, _>("response_json")).unwrap_or(json!({}));
            if let Some(names) = stored["rejected_usernames"].as_array() {
                rejected_usernames = names.iter()
                    .filter_map(|n| n.as_str().map(str::to_string)).collect();
            }
        }
    }

    if !duplicate {
    for c in &body.connections {
        if validate_conn(c).is_err() { rejected += 1; continue; }
        let reported = c.username.trim();
        // Canonicalize the reported name: case-insensitive username,
        // then the legacy core alias user<id> (stats names were
        // user1..user6 before they became panel usernames; a stale
        // agent username_map still sending the alias must not
        // silently lose presence/accounting).
        let user_cols = "id,username,last_seen_at,enabled,start_at,expires_at,\
                         volume_limit_bytes,upload_bytes,download_bytes,owner_admin_id";
        let mut user = sqlx::query(&format!(
            "SELECT {user_cols} FROM users WHERE username=? COLLATE NOCASE"))
            .bind(reported).fetch_optional(&mut *tx).await?;
        if user.is_none() {
            if let Some(id) = reported.strip_prefix("user")
                .and_then(|n| n.parse::<i64>().ok()).filter(|id| *id > 0) {
                user = sqlx::query(&format!("SELECT {user_cols} FROM users WHERE id=?"))
                    .bind(id).fetch_optional(&mut *tx).await?;
            }
        }
        let last_seen = c.last_seen_at.filter(|t| *t > 0).unwrap_or(at).min(at + 30);
        let started = c.started_at.filter(|t| *t > 0).unwrap_or(last_seen).min(last_seen);
        let ip = c.ip.trim();
        let protocol = c.protocol.trim().to_ascii_lowercase();

        // Deleted user still connecting (core not yet synced): keep a
        // tombstoned connection row so the agent is told to close it,
        // instead of rejecting the report and losing the handle.
        let Some(user) = user else {
            let tombstoned: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM user_tombstones \
                 WHERE username=? COLLATE NOCASE AND status='pending'")
                .bind(reported).fetch_one(&mut *tx).await?;
            let existing_tombstone = sqlx::query(
                "SELECT id,username,tombstone FROM connections WHERE external_id=?")
                .bind(c.external_id.trim()).fetch_optional(&mut *tx).await?;
            let is_tombstone_conn = existing_tombstone.as_ref().is_some_and(|r|
                r.get::<i64, _>("tombstone") != 0
                    && r.get::<String, _>("username").eq_ignore_ascii_case(reported));
            if tombstoned == 0 && !is_tombstone_conn {
                rejected += 1;
                if !rejected_usernames.iter().any(|u| u == reported) {
                    rejected_usernames.push(reported.to_string());
                }
                continue; // unknown username: never create a user from telemetry
            }
            match &existing_tombstone {
                Some(row) => {
                    let conn_id: i64 = row.get("id");
                    if c.ended {
                        sqlx::query(
                            "UPDATE connections SET last_seen_at=MAX(last_seen_at,?), \
                             ended_at=?, status='ended', disconnect_status='acked', \
                             disconnect_acked_at=?, disconnect_failed_at=NULL, \
                             upload_bytes=upload_bytes+?, download_bytes=download_bytes+? \
                             WHERE id=?")
                            .bind(last_seen).bind(last_seen).bind(at)
                            .bind(c.upload_delta).bind(c.download_delta).bind(conn_id)
                            .execute(&mut *tx).await?;
                    } else {
                        sqlx::query(
                            "UPDATE connections SET tombstone=1, \
                             ip=CASE WHEN ?='' THEN ip ELSE ? END, \
                             protocol=CASE WHEN ?='' THEN protocol ELSE ? END, \
                             app=COALESCE(?,app), device=COALESCE(?,device), \
                             last_seen_at=MAX(last_seen_at,?), ended_at=NULL, \
                             status='disconnect_requested', disconnect_status='pending', \
                             disconnect_reason='user_deleted', \
                             disconnect_requested_at=COALESCE(disconnect_requested_at,?), \
                             upload_bytes=upload_bytes+?, download_bytes=download_bytes+? \
                             WHERE id=?")
                            .bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                            .bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                            .bind(last_seen).bind(at)
                            .bind(c.upload_delta).bind(c.download_delta).bind(conn_id)
                            .execute(&mut *tx).await?;
                    }
                }
                None => {
                    sqlx::query(
                        "INSERT INTO connections(external_id,user_id,username,ip,protocol,app,device,\
                         started_at,last_seen_at,ended_at,upload_bytes,download_bytes,status,\
                         tombstone,user_deleted_at,disconnect_requested_at,disconnect_status,\
                         disconnect_reason) \
                         VALUES(?,NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                        .bind(c.external_id.trim()).bind(reported)
                        .bind(ip).bind(&protocol).bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                        .bind(started).bind(last_seen)
                        .bind(if c.ended { Some(last_seen) } else { None })
                        .bind(c.upload_delta).bind(c.download_delta)
                        .bind(if c.ended { "ended" } else { "disconnect_requested" })
                        .bind(1i64).bind(at)
                        .bind(if c.ended { None } else { Some(at) })
                        .bind(if c.ended { "acked" } else { "pending" })
                        .bind("user_deleted")
                        .execute(&mut *tx).await?;
                }
            }
            accepted += 1;
            continue;
        };

        let user_id: i64 = user.get("id");
        let username_owned: String = user.get("username");
        let username: &str = &username_owned;
        let existing = sqlx::query(
            "SELECT id,user_id,username,last_seen_at,ended_at,disconnect_requested_at,\
                    disconnect_status,disconnect_reason,tombstone \
             FROM connections WHERE external_id=?")
            .bind(c.external_id.trim()).fetch_optional(&mut *tx).await?;
        let conn_id: i64;
        match &existing {
            Some(row) if row.get::<Option<i64>, _>("user_id") != Some(user_id) => {
                rejected += 1; continue; // external_id belongs to another user
            }
            Some(row) => {
                conn_id = row.get("id");
                let seen = last_seen.max(row.get::<i64, _>("last_seen_at"));
                if c.ended {
                    let was_pending = matches!(
                        row.get::<String, _>("disconnect_status").as_str(),
                        "pending" | "failed")
                        && row.get::<Option<i64>, _>("ended_at").is_none();
                    sqlx::query(
                        "UPDATE connections SET ip=CASE WHEN ?='' THEN ip ELSE ? END, \
                         protocol=CASE WHEN ?='' THEN protocol ELSE ? END, \
                         app=COALESCE(?,app), device=COALESCE(?,device), \
                         last_seen_at=?, ended_at=?, status='ended', \
                         disconnect_status=CASE WHEN disconnect_status IN ('pending','failed') \
                                                THEN 'acked' ELSE disconnect_status END, \
                         disconnect_acked_at=CASE WHEN disconnect_status IN ('pending','failed') \
                                                  THEN ? ELSE disconnect_acked_at END, \
                         disconnect_failed_at=NULL, \
                         upload_bytes=upload_bytes+?, download_bytes=download_bytes+? \
                         WHERE id=?")
                        .bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                        .bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                        .bind(seen).bind(seen).bind(at)
                        .bind(c.upload_delta).bind(c.download_delta).bind(conn_id)
                        .execute(&mut *tx).await?;
                    if was_pending {
                        sqlx::query(
                            "INSERT INTO telemetry_events(connection_id,external_id,kind,detail,created_at) \
                             VALUES(?,?,'disconnect_acked','ended via ingest',?)")
                            .bind(conn_id).bind(c.external_id.trim()).bind(at)
                            .execute(&mut *tx).await?;
                        users::log_event_on(&mut *tx, Some(user_id), username, None,
                            "disconnect_acked", c.external_id.trim()).await?;
                    }
                } else {
                    // A live report for an ended connection reopens it
                    // (agent restarted reusing the id). A previously
                    // acked disconnect is cleared; the block check
                    // below re-enqueues if the user may not connect.
                    sqlx::query(
                        "UPDATE connections SET ip=CASE WHEN ?='' THEN ip ELSE ? END, \
                         protocol=CASE WHEN ?='' THEN protocol ELSE ? END, \
                         app=COALESCE(?,app), device=COALESCE(?,device), \
                         last_seen_at=?, ended_at=NULL, owner_admin_id=?, \
                         disconnect_status=CASE WHEN disconnect_status='acked' \
                                                THEN 'none' ELSE disconnect_status END, \
                         disconnect_reason=CASE WHEN disconnect_status='acked' \
                                                THEN '' ELSE disconnect_reason END, \
                         disconnect_requested_at=CASE WHEN disconnect_status='acked' \
                                                      THEN NULL ELSE disconnect_requested_at END, \
                         status=CASE WHEN disconnect_status IN ('pending','failed') \
                                     THEN 'disconnect_requested' ELSE 'active' END, \
                         upload_bytes=upload_bytes+?, download_bytes=download_bytes+? \
                         WHERE id=?")
                        .bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                        .bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                        .bind(seen).bind(user.get::<Option<i64>, _>("owner_admin_id"))
                        .bind(c.upload_delta).bind(c.download_delta).bind(conn_id)
                        .execute(&mut *tx).await?;
                }
            }
            None => {
                conn_id = sqlx::query(
                    "INSERT INTO connections(external_id,user_id,username,ip,protocol,app,device,\
                     started_at,last_seen_at,ended_at,upload_bytes,download_bytes,status,\
                     owner_admin_id) \
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                    .bind(c.external_id.trim()).bind(user_id).bind(username)
                    .bind(ip).bind(&protocol).bind(clean_opt(&c.app)).bind(clean_opt(&c.device))
                    .bind(started).bind(last_seen)
                    .bind(if c.ended { Some(last_seen) } else { None })
                    .bind(c.upload_delta).bind(c.download_delta)
                    .bind(if c.ended { "ended" } else { "active" })
                    .bind(user.get::<Option<i64>, _>("owner_admin_id"))
                    .execute(&mut *tx).await?.last_insert_rowid();
                // Meaningful event only: first time we see this connection.
                sqlx::query(
                    "INSERT INTO user_events(user_id,username,actor_admin_id,actor_username,action,detail,created_at) \
                     VALUES(?,?,NULL,'','connection_first_seen',?,?)")
                    .bind(user_id).bind(username)
                    .bind(format!("{protocol} {ip}").trim().to_string()).bind(at)
                    .execute(&mut *tx).await?;
            }
        }
        // Usage accounting: user totals + traffic_daily (day of last_seen, UTC).
        if c.upload_delta > 0 || c.download_delta > 0 {
            sqlx::query(
                "UPDATE users SET upload_bytes=upload_bytes+?, download_bytes=download_bytes+? WHERE id=?")
                .bind(c.upload_delta).bind(c.download_delta).bind(user_id)
                .execute(&mut *tx).await?;
            sqlx::query(
                "INSERT INTO traffic_daily(user_id,day,upload_bytes,download_bytes) VALUES(?,?,?,?) \
                 ON CONFLICT(user_id,day) DO UPDATE SET \
                 upload_bytes=upload_bytes+excluded.upload_bytes, \
                 download_bytes=download_bytes+excluded.download_bytes")
                .bind(user_id).bind(date_string(last_seen))
                .bind(c.upload_delta).bind(c.download_delta)
                .execute(&mut *tx).await?;
        }
        // Last-connection snapshot, only from the freshest report.
        let prev_seen: Option<i64> = user.get("last_seen_at");
        if (!c.ended || c.upload_delta > 0 || c.download_delta > 0)
            && prev_seen.is_none_or(|p| last_seen >= p) {
            sqlx::query(
                "UPDATE users SET last_seen_at=?, \
                 last_ip=CASE WHEN ?='' THEN last_ip ELSE ? END, \
                 last_protocol=CASE WHEN ?='' THEN last_protocol ELSE ? END \
                 WHERE id=?")
                .bind(last_seen).bind(ip).bind(ip).bind(&protocol).bind(&protocol)
                .bind(user_id).execute(&mut *tx).await?;
        }
        // Block/disable enforcement for this live connection: enqueue
        // a disconnect when the user may not be connected (including
        // volume exceeded by the deltas just applied), cancel a stale
        // block disconnect when they may.
        if !c.ended {
            let used = user.get::<i64, _>("upload_bytes")
                + user.get::<i64, _>("download_bytes")
                + c.upload_delta + c.download_delta;
            match block_reason(
                user.get::<i64, _>("enabled") != 0,
                user.get("start_at"), user.get("expires_at"),
                user.get("volume_limit_bytes"), used, at) {
                Some(reason) => {
                    sqlx::query(
                        "UPDATE connections SET \
                             disconnect_requested_at=COALESCE(disconnect_requested_at,?), \
                             status='disconnect_requested', \
                             disconnect_status=CASE WHEN disconnect_status='failed' \
                                                    THEN 'failed' ELSE 'pending' END, \
                             disconnect_reason=CASE \
                                 WHEN disconnect_status='pending' \
                                      AND disconnect_reason='admin_requested' \
                                 THEN disconnect_reason ELSE ? END \
                         WHERE id=? AND ended_at IS NULL")
                        .bind(at).bind(reason).bind(conn_id)
                        .execute(&mut *tx).await?;
                }
                None => {
                    sqlx::query(
                        "UPDATE connections SET disconnect_status='none', \
                             disconnect_reason='', disconnect_requested_at=NULL, \
                             disconnect_failed_at=NULL, disconnect_last_error='', \
                             status='active' \
                         WHERE id=? AND ended_at IS NULL \
                           AND disconnect_status IN ('pending','failed') \
                           AND disconnect_reason IN \
                               ('disabled','not_started','expired','volume_exceeded')")
                        .bind(conn_id).execute(&mut *tx).await?;
                }
            }
        }
        accepted += 1;
    }
    }

    ack_settled_tombstones_on(&mut *tx, at).await?;
    let disconnect = disconnect_list_on(&mut *tx, at).await?;
    // Count this delivery attempt for every listed disconnect.
    for item in &disconnect {
        if let Some(cid) = item["connection_id"].as_i64() {
            sqlx::query(
                "UPDATE connections SET disconnect_attempts=disconnect_attempts+1, \
                     disconnect_requested_at=COALESCE(disconnect_requested_at,?), \
                     status='disconnect_requested', \
                     disconnect_status=CASE WHEN disconnect_status='failed' \
                                            THEN 'failed' ELSE 'pending' END, \
                     disconnect_reason=CASE WHEN disconnect_reason='' THEN ? \
                                            ELSE disconnect_reason END \
                 WHERE id=? AND ended_at IS NULL")
                .bind(at).bind(item["reason"].as_str().unwrap_or(""))
                .bind(cid).execute(&mut *tx).await?;
        }
    }
    let tombstones = pending_tombstones_on(&mut *tx).await?;
    let limits = speed_limits_on(&mut *tx).await;
    // Last-ingest + enforcement report commit with the ingest itself.
    sqlx::query(
        "INSERT INTO settings(key,value) VALUES(?,?) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(LAST_INGEST_KEY).bind(at.to_string())
        .execute(&mut *tx).await?;
    if !duplicate {
        if let Some(report) = &body.enforcement {
            store_enforcement_on(&mut *tx, report, at).await?;
        }
        if let Some(rid) = &report_id {
            sqlx::query(
                "INSERT INTO telemetry_reports(kind,report_id,payload_hash,accepted,rejected,\
                                               response_json,created_at) \
                 VALUES('ingest',?,?,?,?,?,?)")
                .bind(rid).bind(&payload_hash).bind(accepted).bind(rejected)
                .bind(json!({"rejected_usernames": rejected_usernames}).to_string())
                .bind(at).execute(&mut *tx).await?;
        }
        // Bounded idempotency retention (30 days).
        sqlx::query("DELETE FROM telemetry_reports WHERE created_at<?")
            .bind(at - 30 * 86_400).execute(&mut *tx).await?;
    }
    tx.commit().await?;

    if duplicate {
        audit::log_event(&pool, "INFO", "telemetry", "", "", "",
            "ingest_duplicate_report",
            "duplicate agent report replayed; deltas not re-applied",
            report_id.as_deref().unwrap_or("")).await;
    } else if !rejected_usernames.is_empty() {
        audit::log_event(&pool, "WARN", "telemetry", "", &rejected_usernames[0], "",
            "ingest_unknown_usernames",
            &format!("telemetry rejected unknown username(s): {}",
                     rejected_usernames.join(", ")), "").await;
    }
    Ok(Json(json!({
        "ok": true, "accepted": accepted, "rejected": rejected,
        "rejected_usernames": rejected_usernames,
        "report_id": report_id, "duplicate": duplicate,
        "disconnect": disconnect,
        "tombstones": tombstones,
        "speed_limits": limits,
        "server_time": at, "generated_at": at, "last_ingest_at": at,
        "ingest_stale": false,
    })))
}

#[derive(Deserialize, Default)]
pub struct AckBody {
    /// Idempotency id (same contract as ingest report_id).
    #[serde(default, alias = "idempotency_key")]
    pub report_id: Option<String>,
    #[serde(default)] pub external_ids: Vec<String>,
    #[serde(default)] pub failed_external_ids: Vec<String>,
    /// Deleted usernames whose tombstone the agent has applied
    /// (core no longer serves them).
    #[serde(default)] pub tombstone_usernames: Vec<String>,
    #[serde(default)] pub acks: Vec<AckItem>,
}
#[derive(Deserialize, Default)]
pub struct AckItem {
    #[serde(default)] pub external_id: Option<String>,
    #[serde(default)] pub username: Option<String>,
    /// "acked" (default) | "failed" — failed keeps the connection in
    /// the disconnect list for retry and records the error.
    #[serde(default)] pub status: Option<String>,
    #[serde(default)] pub error: Option<String>,
}

/// POST /api/telemetry/ack — agent confirms disconnects took effect
/// (or reports failures). Acked connections become `ended` with
/// disconnect_status `acked`; failed ones stay live with status
/// `failed` and are retried on the next ingest. Tombstones are acked
/// explicitly by username, or implicitly once every tombstoned
/// connection of that user has ended.
pub async fn ack(State(state): State<AppState>, headers: HeaderMap,
                 Json(body): Json<AckBody>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    verify_ingest_token(&pool, &headers).await?;
    let report_id = validate_report_id(body.report_id.as_deref())?;
    // Normalize to (external_id, failed, error) + tombstone usernames.
    let mut items: Vec<(String, bool, String)> = vec![];
    for id in &body.external_ids { items.push((id.clone(), false, String::new())); }
    for id in &body.failed_external_ids {
        items.push((id.clone(), true, "agent reported disconnect failure".to_string()));
    }
    let mut tombstone_names: Vec<String> = body.tombstone_usernames.clone();
    for a in &body.acks {
        let failed = matches!(a.status.as_deref()
            .map(|s| s.trim().to_ascii_lowercase()).as_deref(),
            Some("failed") | Some("failure") | Some("error"));
        if let Some(ext) = a.external_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            items.push((ext.to_string(), failed,
                        a.error.clone().unwrap_or_default()));
        } else if let Some(name) = a.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !failed { tombstone_names.push(name.to_string()); }
        }
    }
    if items.len() > 5000 || tombstone_names.len() > 5000 {
        return Err(ApiError::bad("too many acks"));
    }
    let payload_hash = sha256_hex(serde_json::json!({
        "items": items, "tombstones": tombstone_names,
    }).to_string().as_bytes());
    let at = now();
    let (mut acked, mut failed_count, mut unknown) = (0i64, 0i64, 0i64);
    let mut tombstones_acked = 0u64;
    let mut duplicate = false;
    let mut failure_logs: Vec<(String, String, String)> = vec![];
    let mut tx = begin_immediate(&pool).await?;
    if let Some(rid) = &report_id {
        let prior = sqlx::query(
            "SELECT payload_hash,accepted,rejected,response_json FROM telemetry_reports \
             WHERE kind='ack' AND report_id=?")
            .bind(rid).fetch_optional(&mut *tx).await?;
        if let Some(prior) = prior {
            if prior.get::<String, _>("payload_hash") != payload_hash {
                return Err(ApiError::conflict(
                    "report_id already used with a different payload"));
            }
            duplicate = true;
            acked = prior.get("accepted");
            failed_count = prior.get("rejected");
            let stored: Value = serde_json::from_str(
                &prior.get::<String, _>("response_json")).unwrap_or(json!({}));
            unknown = stored["unknown"].as_i64().unwrap_or(0);
            tombstones_acked = stored["tombstones_acked"].as_u64().unwrap_or(0);
        }
    }
    if !duplicate {
        for (external_id, failed, error) in &items {
            let external_id = external_id.trim();
            if external_id.is_empty() || external_id.len() > 128 {
                unknown += 1; continue;
            }
            let row = sqlx::query(
                "SELECT id,user_id,username,protocol,ended_at,disconnect_requested_at,\
                        disconnect_status,tombstone \
                 FROM connections WHERE external_id=?")
                .bind(external_id).fetch_optional(&mut *tx).await?;
            let Some(row) = row else { unknown += 1; continue };
            let conn_id: i64 = row.get("id");
            let username: String = row.get("username");
            if *failed && row.get::<Option<i64>, _>("ended_at").is_none() {
                let err_text: String = if error.trim().is_empty() {
                    "agent reported disconnect failure".to_string()
                } else {
                    audit::redact_secrets(error.trim()).chars().take(500).collect()
                };
                sqlx::query(
                    "UPDATE connections SET status='disconnect_requested', \
                         disconnect_status='failed', disconnect_failed_at=?, \
                         disconnect_last_error=?, \
                         disconnect_requested_at=COALESCE(disconnect_requested_at,?) \
                     WHERE id=?")
                    .bind(at).bind(&err_text).bind(at).bind(conn_id)
                    .execute(&mut *tx).await?;
                sqlx::query(
                    "INSERT INTO telemetry_events(connection_id,external_id,kind,detail,created_at) \
                     VALUES(?,?,'disconnect_failed',?,?)")
                    .bind(conn_id).bind(external_id).bind(&err_text).bind(at)
                    .execute(&mut *tx).await?;
                users::log_event_on(&mut *tx, row.get("user_id"), &username, None,
                    "disconnect_failed", &format!("{external_id}: {err_text}")).await?;
                failure_logs.push((username, row.get::<String, _>("protocol"), err_text));
                failed_count += 1;
                continue;
            }
            if row.get::<Option<i64>, _>("ended_at").is_none() {
                sqlx::query(
                    "UPDATE connections SET ended_at=?, last_seen_at=MAX(last_seen_at,?), \
                     status='ended', disconnect_status='acked', \
                     disconnect_acked_at=?, disconnect_failed_at=NULL, \
                     disconnect_last_error='' WHERE id=?")
                    .bind(at).bind(at).bind(at).bind(conn_id).execute(&mut *tx).await?;
                sqlx::query(
                    "INSERT INTO telemetry_events(connection_id,external_id,kind,detail,created_at) \
                     VALUES(?,?,'disconnect_acked','',?)")
                    .bind(conn_id).bind(external_id).bind(at).execute(&mut *tx).await?;
                if row.get::<Option<i64>, _>("disconnect_requested_at").is_some()
                    || matches!(row.get::<String, _>("disconnect_status").as_str(),
                                "pending" | "failed") {
                    users::log_event_on(&mut *tx, row.get("user_id"), &username, None,
                        "disconnect_acked", external_id).await?;
                }
            } else if matches!(row.get::<String, _>("disconnect_status").as_str(),
                               "pending" | "failed") {
                sqlx::query(
                    "UPDATE connections SET disconnect_status='acked', \
                         disconnect_acked_at=COALESCE(disconnect_acked_at,?), \
                         disconnect_failed_at=NULL WHERE id=?")
                    .bind(at).bind(conn_id).execute(&mut *tx).await?;
            }
            acked += 1;
        }
        for name in &tombstone_names {
            let name = name.trim();
            if name.is_empty() || name.len() > 64 { continue; }
            let res = sqlx::query(
                "UPDATE user_tombstones SET status='acked', acked_at=? \
                 WHERE username=? COLLATE NOCASE AND status='pending'")
                .bind(at).bind(name).execute(&mut *tx).await?;
            tombstones_acked += res.rows_affected();
        }
        tombstones_acked += ack_settled_tombstones_on(&mut *tx, at).await?;
        if let Some(rid) = &report_id {
            sqlx::query(
                "INSERT INTO telemetry_reports(kind,report_id,payload_hash,accepted,rejected,\
                                               response_json,created_at) \
                 VALUES('ack',?,?,?,?,?,?)")
                .bind(rid).bind(&payload_hash).bind(acked).bind(failed_count)
                .bind(json!({"unknown": unknown,
                             "tombstones_acked": tombstones_acked}).to_string())
                .bind(at).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    for (username, protocol, err_text) in failure_logs {
        audit::log_event(&pool, "ERROR", "telemetry", &protocol, &username, "",
            "disconnect_failed",
            &format!("agent could not disconnect {username}: {err_text}"), "").await;
    }
    Ok(Json(json!({"ok": true, "acked": acked, "failed": failed_count,
                   "unknown": unknown, "tombstones_acked": tombstones_acked,
                   "report_id": report_id, "duplicate": duplicate,
                   "server_time": at, "generated_at": at})))
}

pub fn conn_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": r.get::<i64, _>("id"),
        "external_id": r.get::<String, _>("external_id"),
        "user_id": r.get::<Option<i64>, _>("user_id"),
        "username": r.get::<String, _>("username"),
        "ip": r.get::<String, _>("ip"),
        "protocol": r.get::<String, _>("protocol"),
        "app": r.get::<Option<String>, _>("app"),
        "device": r.get::<Option<String>, _>("device"),
        "started_at": r.get::<i64, _>("started_at"),
        "last_seen_at": r.get::<i64, _>("last_seen_at"),
        "ended_at": r.get::<Option<i64>, _>("ended_at"),
        "upload_bytes": r.get::<i64, _>("upload_bytes"),
        "download_bytes": r.get::<i64, _>("download_bytes"),
        "disconnect_requested_at": r.get::<Option<i64>, _>("disconnect_requested_at"),
        // Authoritative disconnect lifecycle: none|pending|acked|failed.
        "disconnect_status": r.get::<String, _>("disconnect_status"),
        "disconnect_reason": r.get::<String, _>("disconnect_reason"),
        "disconnect_attempts": r.get::<i64, _>("disconnect_attempts"),
        "disconnect_last_error": r.get::<String, _>("disconnect_last_error"),
        "disconnect_acked_at": r.get::<Option<i64>, _>("disconnect_acked_at"),
        "disconnect_failed_at": r.get::<Option<i64>, _>("disconnect_failed_at"),
        "tombstone": r.get::<i64, _>("tombstone") != 0,
        "user_deleted": r.get::<i64, _>("tombstone") != 0,
        "user_deleted_at": r.get::<Option<i64>, _>("user_deleted_at"),
        "status": r.get::<String, _>("status"),
        "online": r.get::<Option<i64>, _>("ended_at").is_none()
            && is_online_at(r.get::<i64, _>("last_seen_at"), now()),
        // Not ended but no report inside the online window: the core
        // stopped reporting it (idle stats entry / agent down). UI
        // must show offline, not the stored 'active' status.
        "stale": r.get::<Option<i64>, _>("ended_at").is_none()
            && !is_online_at(r.get::<i64, _>("last_seen_at"), now()),
    })
}

#[derive(Deserialize, Default)]
pub struct ConnQ {
    pub status: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// GET /api/connections — owner/admin all, operator own users only,
/// viewer denied (IPs are sensitive).
pub async fn list_connections(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                              Query(q): Query<ConnQ>) -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access connections")); }
    let pool = state.pool().await;
    let mut where_sql = String::from(" WHERE 1=1");
    let mut binds: Vec<String> = vec![];
    let mut scope: Vec<i64> = vec![];
    let mut fresh_since: Option<i64> = None;
    if ctx.is_operator() {
        where_sql.push_str(" AND (u.owner_admin_id=? OR c.owner_admin_id=?)");
        scope.push(ctx.admin_id);
        scope.push(ctx.admin_id);
    }
    match q.status.as_deref() {
        None | Some("") | Some("all") => {}
        // "Active" means online now: not ended AND seen inside the
        // window. Stale not-ended rows are history, not active.
        Some("active") => { where_sql.push_str(" AND c.ended_at IS NULL AND c.last_seen_at>=?");
            fresh_since = Some(now() - ONLINE_WINDOW_SECS); }
        Some("ended") => where_sql.push_str(" AND c.ended_at IS NOT NULL"),
        Some("disconnect_requested") | Some("disconnect_pending") | Some("pending") =>
            where_sql.push_str(
                " AND c.disconnect_status='pending' AND c.ended_at IS NULL"),
        Some("disconnect_failed") | Some("failed") =>
            where_sql.push_str(
                " AND c.disconnect_status='failed' AND c.ended_at IS NULL"),
        Some("disconnect_acked") | Some("acked") =>
            where_sql.push_str(" AND c.disconnect_status='acked'"),
        Some("tombstone") | Some("user_deleted") =>
            where_sql.push_str(" AND c.tombstone=1"),
        Some(other) => return Err(ApiError::bad(format!("unknown status filter: {other}"))),
    }
    if let Some(s) = &q.search {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND (c.username LIKE ? OR c.ip LIKE ? OR c.protocol LIKE ?)");
            let pat = format!("%{}%", s.trim());
            binds.extend([pat.clone(), pat.clone(), pat]);
        }
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let offset = q.offset.unwrap_or(0).max(0);
    let count_sql = format!(
        "SELECT COUNT(*) FROM connections c LEFT JOIN users u ON u.id=c.user_id{where_sql}");
    let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &scope { cq = cq.bind(b); }
    if let Some(f) = fresh_since { cq = cq.bind(f); }
    for b in &binds { cq = cq.bind(b); }
    let total: i64 = cq.fetch_one(&pool).await?;
    let sql = format!(
        "SELECT c.* FROM connections c LEFT JOIN users u ON u.id=c.user_id{where_sql} \
         ORDER BY c.last_seen_at DESC, c.id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&sql);
    for b in &scope { query = query.bind(b); }
    if let Some(f) = fresh_since { query = query.bind(f); }
    for b in &binds { query = query.bind(b); }
    let rows = query.bind(limit).bind(offset).fetch_all(&pool).await?;
    let fresh = freshness_json(&pool).await;
    Ok(Json(json!({"items": rows.iter().map(conn_json).collect::<Vec<_>>(),
                   "total": total, "online_window_seconds": ONLINE_WINDOW_SECS,
                   "generated_at": fresh["generated_at"],
                   "last_ingest_at": fresh["last_ingest_at"],
                   "ingest_stale": fresh["ingest_stale"],
                   "ingest_age_seconds": fresh["ingest_age_seconds"],
                   "agent_state": fresh["agent_state"]})))
}

/// GET /api/users/{id}/connections — history, scoped like the user.
pub async fn user_connections(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                              Path(id): Path<i64>, Query(q): Query<ConnQ>)
    -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot access connections")); }
    let pool = state.pool().await;
    users::fetch_user_scoped(&pool, &ctx, id).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let rows = sqlx::query(
        "SELECT * FROM connections WHERE user_id=? ORDER BY last_seen_at DESC, id DESC LIMIT ?")
        .bind(id).bind(limit).fetch_all(&pool).await?;
    let fresh = freshness_json(&pool).await;
    Ok(Json(json!({"items": rows.iter().map(conn_json).collect::<Vec<_>>(),
                   "total": rows.len(),
                   "generated_at": fresh["generated_at"],
                   "last_ingest_at": fresh["last_ingest_at"],
                   "ingest_stale": fresh["ingest_stale"],
                   "agent_state": fresh["agent_state"]})))
}

/// POST /api/connections/{id}/disconnect — request a disconnect.
/// Honest semantics: the core agent receives it on its next ingest and
/// must ack; this is not an instant kill by the panel itself. The
/// connection's disconnect_status becomes `pending` (then `acked` or
/// `failed` from the agent's ack).
pub async fn request_disconnect(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                                Path(id): Path<i64>) -> ApiResult<Json<Value>>
{
    if ctx.is_viewer() { return Err(ApiError::forbidden("viewers cannot disconnect")); }
    let pool = state.pool().await;
    let mut tx = begin_immediate(&pool).await?;
    let row = sqlx::query(
        "SELECT c.*, u.owner_admin_id AS user_owner_admin_id FROM connections c \
         LEFT JOIN users u ON u.id=c.user_id WHERE c.id=?")
        .bind(id).fetch_optional(&mut *tx).await?
        .ok_or_else(|| ApiError::not_found("connection not found"))?;
    let owner = row.get::<Option<i64>, _>("user_owner_admin_id")
        .or_else(|| row.get::<Option<i64>, _>("owner_admin_id"));
    if ctx.is_operator() && owner != Some(ctx.admin_id) {
        return Err(ApiError::not_found("connection not found"));
    }
    if row.get::<Option<i64>, _>("ended_at").is_some() {
        return Ok(Json(json!({"ok": true, "already_ended": true,
            "disconnect_status": row.get::<String, _>("disconnect_status"),
            "connection": conn_json(&row),
            "message": "connection already ended"})));
    }
    let at = now();
    let already = matches!(row.get::<String, _>("disconnect_status").as_str(),
                           "pending" | "failed");
    if !already {
        sqlx::query(
            "UPDATE connections SET disconnect_requested_at=?, \
                 status='disconnect_requested', disconnect_status='pending', \
                 disconnect_reason='admin_requested', disconnect_failed_at=NULL, \
                 disconnect_last_error='' WHERE id=?")
            .bind(at).bind(id).execute(&mut *tx).await?;
        users::log_event_on(&mut *tx, row.get("user_id"),
            &row.get::<String, _>("username"), Some(&ctx), "disconnect_requested",
            &row.get::<String, _>("external_id")).await?;
        audit::log_on(&mut *tx, Some(ctx.admin_id), "connection.disconnect_request",
            &row.get::<String, _>("username"),
            &row.get::<String, _>("external_id")).await?;
    }
    let fresh = sqlx::query("SELECT * FROM connections WHERE id=?").bind(id)
        .fetch_one(&mut *tx).await?;
    tx.commit().await?;
    if !already {
        audit::log_event(&pool, "WARN", "telemetry",
            &row.get::<String, _>("protocol"),
            &row.get::<String, _>("username"), &ctx.username,
            "disconnect_requested",
            &format!("disconnect requested for {} ({})",
                     row.get::<String, _>("username"),
                     row.get::<String, _>("external_id")), "").await;
    }
    Ok(Json(json!({"ok": true, "already_ended": false,
        "disconnect_status": fresh.get::<String, _>("disconnect_status"),
        "connection": conn_json(&fresh),
        "message": "disconnect requested; the core agent applies it on its next telemetry report and acks — not an instant kill"})))
}

/// Annotate user JSON objects with online/active-connection/device
/// counts derived from fresh (<=120s) not-ended connections.
pub async fn annotate_users(pool: &SqlitePool, items: &mut [Value]) {
    let at = now();
    let report: Value = serde_json::from_str(
        &settings::get(pool, ENFORCEMENT_KEY).await).unwrap_or(json!(null));
    for item in items.iter_mut() {
        item["speed_enforcement"] = json!(speed_enforcement_state(
            item["speed_limit_up_kbps"].as_i64().unwrap_or(0),
            item["speed_limit_down_kbps"].as_i64().unwrap_or(0),
            item["username"].as_str().unwrap_or(""), &report, at));
    }
    for item in items.iter_mut() {
        // Online comes only from a fresh not-ended connection below.
        // users.last_seen_at alone pinned ended/idle users online.
        item["online"] = json!(false);
        item["active_connections"] = json!(0);
        item["distinct_devices"] = json!(0);
        item["disconnect_pending"] = json!(0);
        item["disconnect_failed"] = json!(0);
    }
    if items.is_empty() { return; }
    let ids: Vec<i64> = items.iter().filter_map(|u| u["id"].as_i64()).collect();
    if ids.is_empty() { return; }
    let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT user_id, ip, device FROM connections \
         WHERE ended_at IS NULL AND last_seen_at>=? AND user_id IN ({placeholders})");
    let mut q = sqlx::query(&sql).bind(at - ONLINE_WINDOW_SECS);
    for id in &ids { q = q.bind(id); }
    let rows = q.fetch_all(pool).await.unwrap_or_default();
    let mut counts: HashMap<i64, (i64, HashSet<String>)> = HashMap::new();
    for r in &rows {
        let entry = counts.entry(r.get::<i64, _>("user_id")).or_default();
        entry.0 += 1;
        entry.1.insert(device_key(r.get::<Option<String>, _>("device").as_deref(),
                                  &r.get::<String, _>("ip")));
    }
    for item in items.iter_mut() {
        if let Some((count, devices)) = item["id"].as_i64().and_then(|id| counts.get(&id)) {
            item["active_connections"] = json!(count);
            item["distinct_devices"] = json!(devices.len());
            if *count > 0 { item["online"] = json!(true); }
        }
    }
    // Pending/failed disconnect counts (visible in user list/detail).
    let disc_sql = format!(
        "SELECT user_id, disconnect_status, COUNT(*) AS n FROM connections \
         WHERE ended_at IS NULL AND disconnect_status IN ('pending','failed') \
           AND user_id IN ({placeholders}) GROUP BY user_id, disconnect_status");
    let mut dq = sqlx::query(&disc_sql);
    for id in &ids { dq = dq.bind(id); }
    for r in dq.fetch_all(pool).await.unwrap_or_default() {
        let uid: i64 = r.get("user_id");
        let key = if r.get::<String, _>("disconnect_status") == "failed" {
            "disconnect_failed"
        } else { "disconnect_pending" };
        for item in items.iter_mut() {
            if item["id"].as_i64() == Some(uid) {
                item[key] = json!(r.get::<i64, _>("n"));
            }
        }
    }
}

/// Scoped online-user / active-connection counts for the dashboard.
pub async fn online_counts(pool: &SqlitePool, ctx: &AdminCtx) -> (i64, i64) {
    let since = now() - ONLINE_WINDOW_SECS;
    let (users_sql, conns_sql) = if ctx.is_operator() {
        ("SELECT COUNT(DISTINCT c.user_id) FROM connections c JOIN users u ON u.id=c.user_id \
          WHERE c.ended_at IS NULL AND c.last_seen_at>=? AND u.owner_admin_id=?",
         "SELECT COUNT(*) FROM connections c JOIN users u ON u.id=c.user_id \
          WHERE c.ended_at IS NULL AND c.last_seen_at>=? AND u.owner_admin_id=?")
    } else {
        ("SELECT COUNT(DISTINCT user_id) FROM connections \
          WHERE ended_at IS NULL AND last_seen_at>=?",
         "SELECT COUNT(*) FROM connections WHERE ended_at IS NULL AND last_seen_at>=?")
    };
    let mut q1 = sqlx::query_scalar::<_, i64>(users_sql).bind(since);
    let mut q2 = sqlx::query_scalar::<_, i64>(conns_sql).bind(since);
    if ctx.is_operator() { q1 = q1.bind(ctx.admin_id); q2 = q2.bind(ctx.admin_id); }
    (q1.fetch_one(pool).await.unwrap_or(0), q2.fetch_one(pool).await.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn speed_enforcement_states() {
        let report = json!({"reported_at": 1000, "mode": "police",
            "enforced_users": ["alice"], "unenforced_users": ["bob"]});
        assert_eq!(speed_enforcement_state(0, 0, "alice", &report, 1100), "unlimited");
        assert_eq!(speed_enforcement_state(1000, 0, "alice", &report, 1100), "active");
        assert_eq!(speed_enforcement_state(0, 1000, "bob", &report, 1100), "not_enforced");
        assert_eq!(speed_enforcement_state(1000, 0, "carol", &report, 1100), "unknown");
        // Stale report -> unknown, never claim active.
        assert_eq!(speed_enforcement_state(1000, 0, "alice", &report,
            1000 + ENFORCEMENT_FRESH_SECS + 1), "unknown");
        assert_eq!(speed_enforcement_state(1000, 0, "alice", &json!(null), 1100), "unknown");
    }
    #[test]
    fn ct_eq_and_validation() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        let ok = IngestConn { external_id: "c1".into(), username: "alice".into(),
            ip: "203.0.113.7".into(), protocol: "vless".into(), ..Default::default() };
        assert!(validate_conn(&ok).is_ok());
        let bad_ip = IngestConn { ip: "not-an-ip".into(), ..IngestConn {
            external_id: "c1".into(), username: "alice".into(), ..Default::default() } };
        assert!(validate_conn(&bad_ip).is_err());
        let bad_delta = IngestConn { upload_delta: -1, ..IngestConn {
            external_id: "c1".into(), username: "alice".into(), ..Default::default() } };
        assert!(validate_conn(&bad_delta).is_err());
    }
    #[test]
    fn block_reason_precedence() {
        assert_eq!(block_reason(false, Some(2000), Some(500), 10, 10, 1000), Some("disabled"));
        assert_eq!(block_reason(true, Some(2000), Some(500), 10, 10, 1000), Some("not_started"));
        assert_eq!(block_reason(true, None, Some(500), 10, 10, 1000), Some("expired"));
        assert_eq!(block_reason(true, None, Some(5000), 10, 10, 1000), Some("volume_exceeded"));
        assert_eq!(block_reason(true, None, Some(5000), 10, 1, 1000), None);
        assert_eq!(block_reason(true, None, None, 0, 999, 1000), None);
    }
    #[test]
    fn report_id_validation_and_stale() {
        assert_eq!(validate_report_id(None).unwrap(), None);
        assert_eq!(validate_report_id(Some("")).unwrap(), None);
        assert_eq!(validate_report_id(Some("agent-2026-0001")).unwrap().as_deref(),
                   Some("agent-2026-0001"));
        assert!(validate_report_id(Some("short")).is_err());
        assert!(validate_report_id(Some("has space in it......")).is_err());
        assert!(ingest_is_stale(None, 1000));
        assert!(!ingest_is_stale(Some(1000), 1000 + INGEST_STALE_SECS));
        assert!(ingest_is_stale(Some(1000), 1000 + INGEST_STALE_SECS + 1));
    }
    #[test]
    fn agent_state_distinguishes_wiring_from_stale() {
        // No token + no report = agent never set up/launched, which
        // must not be labelled as outdated cores/data.
        assert_eq!(agent_state(None, false, 1000), "not_setup");
        assert_eq!(agent_state(None, true, 1000), "never_reported");
        assert_eq!(agent_state(Some(1000), true, 1000 + INGEST_STALE_SECS), "fresh");
        assert_eq!(agent_state(Some(1000), true, 1000 + INGEST_STALE_SECS + 1), "stale");
        assert!(agent_state_message("not_setup", None).contains("not set up"));
        assert!(agent_state_message("never_reported", None).contains("never"));
        assert!(agent_state_message("stale", Some(999)).contains("999s"));
    }
    #[test]
    fn device_key_prefers_device() {
        assert_eq!(device_key(Some("phone-1"), "1.2.3.4"), "dev:phone-1");
        assert_eq!(device_key(Some("  "), "1.2.3.4"), "ip:1.2.3.4");
        assert_eq!(device_key(None, "1.2.3.4"), "ip:1.2.3.4");
    }
}
