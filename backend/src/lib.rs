pub mod api;
pub mod config;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod dashboard;
pub mod geo;
pub mod inbounds;
pub mod maintenance;
pub mod operators;
pub mod protocols;
pub mod secrets;
pub mod servers;
pub mod settings;
pub mod speedtest;
pub mod sponsor;
pub mod subformats;
pub mod subscriptions;
pub mod sudoku_users;
pub mod telemetry;
pub mod telegram;
pub mod users;
pub mod updater;

use axum::{http::StatusCode, response::{IntoResponse, Response}, Json};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions}, SqlitePool};
use std::{collections::HashMap, path::{Path, PathBuf}, sync::Arc, time::{SystemTime, UNIX_EPOCH}};
use tokio::sync::{Mutex, RwLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct AppState {
    pub pool: Arc<RwLock<SqlitePool>>,
    pub db_path: PathBuf,
    pub backup_dir: PathBuf,
    /// General API rate limit (Stage 7): key -> request timestamps (60s
    /// window), in-memory only. Login lockout is persistent (DB).
    pub api_rate: Arc<Mutex<HashMap<String, Vec<i64>>>>,
    pub api_rate_limit_per_min: u32,
    /// Built frontend to serve as static files (None = API-only).
    pub frontend_dir: Option<PathBuf>,
    /// Log file read by GET /api/server/logs (None = env/default path).
    pub log_file: Option<PathBuf>,
    /// Actual panel port this process serves on (settings fallback).
    pub panel_port: u16,
    /// Speed-test job state (one run at a time, in-memory only).
    pub speedtest: speedtest::SpeedState,
    /// Self-update job state (one at a time, in-memory only).
    pub update: updater::UpdateState,
}
impl AppState {
    pub async fn pool(&self) -> SqlitePool { self.pool.read().await.clone() }
}

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);
impl ApiError {
    pub fn new(s: StatusCode, m: impl Into<String>) -> Self { Self(s, m.into()) }
    pub fn bad(m: impl Into<String>) -> Self { Self(StatusCode::BAD_REQUEST, m.into()) }
    pub fn unauthorized() -> Self { Self(StatusCode::UNAUTHORIZED, "unauthorized".into()) }
    pub fn not_found(m: impl Into<String>) -> Self { Self(StatusCode::NOT_FOUND, m.into()) }
    pub fn conflict(m: impl Into<String>) -> Self { Self(StatusCode::CONFLICT, m.into()) }
    pub fn forbidden(m: impl Into<String>) -> Self { Self(StatusCode::FORBIDDEN, m.into()) }
    pub fn internal(m: impl Into<String>) -> Self { Self(StatusCode::INTERNAL_SERVER_ERROR, m.into()) }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e {
            if db.is_unique_violation() { return ApiError::conflict("already exists"); }
        }
        tracing::error!("db error: {e}");
        ApiError::internal("database error")
    }
}
pub type ApiResult<T> = Result<T, ApiError>;

/// Begin a write transaction that takes SQLite's reserved lock up
/// front (BEGIN IMMEDIATE). Check-then-write sequences (quota,
/// first-admin, bulk, extend/add-volume) must use this so concurrent
/// writers serialize on the busy timeout instead of both passing the
/// check and one failing (or worse, both committing) at write time.
pub async fn begin_immediate(
    pool: &SqlitePool,
) -> ApiResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
    Ok(pool.begin_with("BEGIN IMMEDIATE").await?)
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new(); h.update(data); hex::encode(h.finalize())
}
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}
pub fn random_bytes(bytes: usize) -> Vec<u8> {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// SQLite pool size: VIREON_DB_POOL_SIZE (1..=20, default 5). Small
/// panels on 512MB hosts can set 2-3; WAL allows concurrent readers.
pub fn db_pool_size() -> u32 {
    std::env::var("VIREON_DB_POOL_SIZE").ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|v| v.clamp(1, 20)).unwrap_or(3)  // weak VPS: SQLite writers serialize anyway
}

/// Before applying pending migrations to an existing database, take a
/// consistent snapshot next to it (`<db>.pre-upgrade-v<N>-<ts>.bak`,
/// mode 0600) via VACUUM INTO. Fresh databases and up-to-date ones get
/// no snapshot. A failed snapshot aborts the migration — upgrading
/// without a way back is worse than not upgrading.
async fn pre_migration_backup(pool: &SqlitePool, path: &Path) -> Result<(), sqlx::Error> {
    let migrator = sqlx::migrate!("../migrations");
    let latest = migrator.migrations.iter().map(|m| m.version).max().unwrap_or(0);
    let has_table: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_sqlx_migrations'")
        .fetch_one(pool).await?;
    if has_table == 0 { return Ok(()); } // fresh DB, nothing to protect yet
    let applied: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(version) FROM _sqlx_migrations WHERE success=1")
        .fetch_one(pool).await?;
    let applied = applied.unwrap_or(0);
    // Pending = any bundled migration not recorded as applied. MAX
    // alone misses a missing middle version (snapshot skipped, then
    // the migration ran unprotected).
    let applied_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM _sqlx_migrations WHERE success=1")
        .fetch_one(pool).await?;
    if applied >= latest && applied_count >= migrator.migrations.len() as i64 {
        return Ok(());
    }
    let dest = PathBuf::from(format!("{}.pre-upgrade-v{}-{}.bak",
        path.display(), applied, now()));
    let dest_str = dest.to_string_lossy().to_string();
    sqlx::query("VACUUM INTO ?").bind(&dest_str).execute(pool).await
        .map_err(|e| sqlx::Error::Configuration(
            format!("pre-migration backup to {} failed, migration aborted: {e}",
                    dest.display()).into()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
    }
    tracing::info!("pre-migration backup written: {}", dest.display());
    Ok(())
}

pub async fn connect_db(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() { let _ = std::fs::create_dir_all(parent); }
    }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5))
        // Low-resource tuning: ~2MB page cache per connection, temp
        // tables in RAM, mmap off (predictable RSS on small hosts).
        .pragma("cache_size", "-2000")
        .pragma("temp_store", "MEMORY")
        .pragma("mmap_size", "0")
        // Overwrite freed pages so replaced plaintext secrets do not
        // linger in the DB file (see secrets::encrypt_existing_secrets).
        .pragma("secure_delete", "ON");
    let pool = SqlitePoolOptions::new().max_connections(db_pool_size())
        .connect_with(opts).await?;
    pre_migration_backup(&pool, path).await?;
    sqlx::migrate!("../migrations").run(&pool).await
        .map_err(|e| sqlx::Error::Configuration(e.to_string().into()))?;
    settings::ensure_defaults(&pool).await?;
    inbounds::seed_defaults(&pool).await;
    // Encrypt plaintext secret rows at rest (idempotent) and verify
    // encrypted rows decrypt with the configured server key. A
    // wrong/missing key aborts startup with a clear error rather
    // than serving broken configs or falling back to plaintext.
    secrets::encrypt_existing_secrets(&pool).await
        .map_err(|e| sqlx::Error::Configuration(
            format!("secret encryption at rest: {e}").into()))?;
    Ok(pool)
}

pub async fn make_state(db_path: PathBuf, backup_dir: PathBuf) -> Result<AppState, sqlx::Error> {
    let _ = std::fs::create_dir_all(&backup_dir);
    let pool = connect_db(&db_path).await?;
    let frontend_dir = std::env::var("VIREON_FRONTEND_DIR")
        .or_else(|_| std::env::var("VIREON_STATIC_DIR"))
        .ok().filter(|v| !v.is_empty() && v != "none").map(PathBuf::from);
    let panel_port = std::env::var("VIREON_PANEL_PORT").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(8080);
    Ok(AppState {
        pool: Arc::new(RwLock::new(pool)),
        db_path, backup_dir,
        api_rate: Arc::new(Mutex::new(HashMap::new())),
        api_rate_limit_per_min: std::env::var("VIREON_API_RATE_LIMIT_PER_MIN").ok()
            .and_then(|v| v.trim().parse::<u32>().ok()).filter(|v| *v > 0)
            .unwrap_or(600),
        frontend_dir,
        log_file: std::env::var("VIREON_LOG_FILE").ok()
            .filter(|v| !v.is_empty()).map(PathBuf::from),
        panel_port,
        speedtest: speedtest::SpeedState::default(),
        update: updater::UpdateState::default(),
    })
}

pub fn build_app(state: AppState) -> axum::Router {
    api::router(state)
}
