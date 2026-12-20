pub mod api;
pub mod config;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod dashboard;
pub mod geo;
pub mod inbounds;
pub mod protocols;
pub mod servers;
pub mod settings;
pub mod subscriptions;
pub mod telegram;
pub mod users;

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
    pub login_failures: Arc<Mutex<HashMap<String, Vec<i64>>>>,
    /// Built frontend to serve as static files (None = API-only).
    pub frontend_dir: Option<PathBuf>,
    /// Log file read by GET /api/server/logs (None = env/default path).
    pub log_file: Option<PathBuf>,
    /// Actual panel port this process serves on (settings fallback).
    pub panel_port: u16,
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

pub async fn connect_db(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() { let _ = std::fs::create_dir_all(parent); }
    }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePoolOptions::new().max_connections(5).connect_with(opts).await?;
    sqlx::migrate!("../migrations").run(&pool).await
        .map_err(|e| sqlx::Error::Configuration(e.to_string().into()))?;
    settings::ensure_defaults(&pool).await?;
    inbounds::seed_defaults(&pool).await;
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
        login_failures: Arc::new(Mutex::new(HashMap::new())),
        frontend_dir,
        log_file: std::env::var("VIREON_LOG_FILE").ok()
            .filter(|v| !v.is_empty()).map(PathBuf::from),
        panel_port,
    })
}

pub fn build_app(state: AppState) -> axum::Router {
    api::router(state)
}
