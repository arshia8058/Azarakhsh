//! Stage 1: operator (panel account) management + quota enforcement.
//! Accounts live in `admins` with a role; only the owner manages them
//! (enforced by auth::authorize and re-checked here).
use crate::{audit, auth::{self, AdminCtx}, begin_immediate, now, telegram, users::FlexTime, ApiError, ApiResult, AppState};
use axum::{extract::{Path, State}, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

// ---------- pure quota logic (unit-tested) ----------

/// Volume quota: quota 0 = unlimited. When the quota is finite an
/// unlimited (0) user limit is not allowed, and the sum of the other
/// users' limits plus the new limit must fit.
pub fn check_volume_quota(quota: i64, allocated_others: i64, new_limit: i64) -> Result<(), String> {
    if quota <= 0 { return Ok(()); }
    if new_limit <= 0 {
        return Err("unlimited volume is not allowed with a finite quota".into());
    }
    if allocated_others.saturating_add(new_limit) > quota {
        return Err(format!(
            "volume quota exceeded: allocated {allocated_others} + {new_limit} > quota {quota}"));
    }
    Ok(())
}

pub fn check_user_count_quota(quota_users: i64, current_count: i64) -> Result<(), String> {
    if quota_users > 0 && current_count >= quota_users {
        return Err(format!("user quota exceeded: {current_count}/{quota_users}"));
    }
    Ok(())
}

pub fn credit_expired(credit_expires_at: Option<i64>, at: i64) -> bool {
    matches!(credit_expires_at, Some(e) if e > 0 && e <= at)
}

// ---------- DB-backed enforcement (used by users.rs) ----------

pub struct AccountQuota {
    pub role: String,
    pub quota_volume_bytes: i64,
    pub quota_users: i64,
    pub credit_expires_at: Option<i64>,
    pub enabled: bool,
}

/// Account quota row on any executor. Inside a BEGIN IMMEDIATE
/// transaction this read is serialized against other writers, which
/// is what makes the quota check-then-write sequence concurrent-safe:
/// two creates racing for the last quota slot cannot both pass.
pub async fn account_quota_on<'c, E>(exec: E, admin_id: i64) -> ApiResult<AccountQuota>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let row = sqlx::query(
        "SELECT role,quota_volume_bytes,quota_users,credit_expires_at,enabled \
         FROM admins WHERE id=?")
        .bind(admin_id).fetch_optional(exec).await?
        .ok_or_else(|| ApiError::bad("owner_admin_id does not exist"))?;
    Ok(AccountQuota { role: row.get("role"),
        quota_volume_bytes: row.get("quota_volume_bytes"),
        quota_users: row.get("quota_users"),
        credit_expires_at: row.get("credit_expires_at"),
        enabled: row.get::<i64, _>("enabled") != 0 })
}

/// Allocated = live sum of volume_limit_bytes over the account's users
/// (deleting a user therefore refunds automatically). Unlimited users
/// contribute 0 to the sum but are flagged.
pub async fn allocation_on<'c, E>(exec: E, admin_id: i64, exclude_user: Option<i64>)
    -> ApiResult<(i64, i64, bool)>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS cnt, \
                COALESCE(SUM(CASE WHEN volume_limit_bytes>0 THEN volume_limit_bytes ELSE 0 END),0) AS alloc, \
                COALESCE(SUM(CASE WHEN volume_limit_bytes=0 THEN 1 ELSE 0 END),0) AS unlimited \
         FROM users WHERE owner_admin_id=? AND (? IS NULL OR id<>?)")
        .bind(admin_id).bind(exclude_user).bind(exclude_user)
        .fetch_one(exec).await?;
    Ok((row.get("alloc"), row.get("cnt"), row.get::<i64, _>("unlimited") > 0))
}

pub async fn allocation(pool: &SqlitePool, admin_id: i64, exclude_user: Option<i64>)
    -> ApiResult<(i64, i64, bool)>
{
    allocation_on(pool, admin_id, exclude_user).await
}

/// Enforce the target account's volume quota for a create/update/
/// add-volume resulting in `new_limit` for user `exclude_user`.
/// Owners are exempt; a finite quota also refuses to keep pre-existing
/// unlimited users of that account untouched-but-counted (they would
/// make the allocation meaningless), except when the operation itself
/// is shrinking that same user to a finite limit. MUST be called on
/// the same BEGIN IMMEDIATE transaction as the write it guards.
pub async fn enforce_volume_quota_on(exec: &mut sqlx::sqlite::SqliteConnection,
                                  owner_admin_id: i64,
                                  exclude_user: Option<i64>, new_limit: i64) -> ApiResult<()> {
    let acc = account_quota_on(&mut *exec, owner_admin_id).await?;
    if acc.role == "owner" || acc.quota_volume_bytes <= 0 { return Ok(()); }
    let (allocated, _cnt, has_unlimited) =
        allocation_on(&mut *exec, owner_admin_id, exclude_user).await?;
    if has_unlimited {
        return Err(ApiError::forbidden(
            "account has unlimited-volume users but a finite quota; fix those first"));
    }
    check_volume_quota(acc.quota_volume_bytes, allocated, new_limit)
        .map_err(ApiError::forbidden)
}

pub async fn enforce_volume_quota(pool: &SqlitePool, owner_admin_id: i64,
                                  exclude_user: Option<i64>, new_limit: i64) -> ApiResult<()> {
    let mut tx = begin_immediate(pool).await?;
    enforce_volume_quota_on(&mut tx, owner_admin_id, exclude_user, new_limit).await
}

pub async fn enforce_create_quota_on(exec: &mut sqlx::sqlite::SqliteConnection,
                                     owner_admin_id: i64, volume: i64)
    -> ApiResult<()> {
    let acc = account_quota_on(&mut *exec, owner_admin_id).await?;
    if acc.role != "owner" {
        let (_alloc, cnt, _unlim) = allocation_on(&mut *exec, owner_admin_id, None).await?;
        check_user_count_quota(acc.quota_users, cnt).map_err(ApiError::forbidden)?;
    }
    enforce_volume_quota_on(exec, owner_admin_id, None, volume).await
}

pub async fn enforce_create_quota(pool: &SqlitePool, owner_admin_id: i64, volume: i64)
    -> ApiResult<()>
{
    let mut tx = begin_immediate(pool).await?;
    enforce_create_quota_on(&mut tx, owner_admin_id, volume).await
}

/// Credit expiry blocks create/extend/add-volume for the acting
/// non-owner account.
pub fn enforce_credit(ctx: &AdminCtx) -> ApiResult<()> {
    if !ctx.is_owner() && credit_expired(ctx.credit_expires_at, now()) {
        return Err(ApiError::forbidden("credit has expired"));
    }
    Ok(())
}

/// The *owning* account's credit is checked on the transaction too,
/// whoever the actor is: an owner/admin creating or extending a user
/// for a credit-expired operator must not bypass that operator's
/// credit expiry (the user still consumes the operator's credit).
/// Owners (the role) are exempt, as with quota.
pub async fn enforce_owner_credit_on<'c, E>(exec: E, owner_admin_id: i64) -> ApiResult<()>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let acc = account_quota_on(exec, owner_admin_id).await?;
    if acc.role != "owner" && credit_expired(acc.credit_expires_at, now()) {
        return Err(ApiError::forbidden("owner account credit has expired"));
    }
    Ok(())
}

// ---------- operator CRUD + report (owner only) ----------

fn row_report(r: &sqlx::sqlite::SqliteRow) -> Value {
    let quota: i64 = r.get("quota_volume_bytes");
    let allocated: i64 = r.get("allocated_volume_bytes");
    json!({
        "id": r.get::<i64, _>("id"), "username": r.get::<String, _>("username"),
        "role": r.get::<String, _>("role"), "enabled": r.get::<i64, _>("enabled") != 0,
        "quota_volume_bytes": quota, "quota_users": r.get::<i64, _>("quota_users"),
        "credit_expires_at": r.get::<Option<i64>, _>("credit_expires_at"),
        "created_by": r.get::<Option<i64>, _>("created_by"),
        "created_at": r.get::<i64, _>("created_at"),
        "user_count": r.get::<i64, _>("user_count"),
        "allocated_volume_bytes": allocated,
        "used_volume_bytes": r.get::<i64, _>("used_volume_bytes"),
        "remaining_volume_bytes": if quota > 0 { json!((quota - allocated).max(0)) } else { Value::Null },
        "has_unlimited_users": r.get::<i64, _>("unlimited_users") > 0,
    })
}

const REPORT_SELECT: &str =
    "SELECT a.id,a.username,a.role,a.enabled,a.quota_volume_bytes,a.quota_users,\
            a.credit_expires_at,a.created_by,a.created_at,\
            COUNT(u.id) AS user_count,\
            COALESCE(SUM(CASE WHEN u.volume_limit_bytes>0 THEN u.volume_limit_bytes ELSE 0 END),0) AS allocated_volume_bytes,\
            COALESCE(SUM(u.upload_bytes+u.download_bytes),0) AS used_volume_bytes,\
            COALESCE(SUM(CASE WHEN u.id IS NOT NULL AND u.volume_limit_bytes=0 THEN 1 ELSE 0 END),0) AS unlimited_users \
     FROM admins a LEFT JOIN users u ON u.owner_admin_id=a.id";

pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    let pool = state.pool().await;
    let rows = sqlx::query(&format!("{REPORT_SELECT} GROUP BY a.id ORDER BY a.id"))
        .fetch_all(&pool).await?;
    Ok(Json(json!({"items": rows.iter().map(row_report).collect::<Vec<_>>()})))
}

async fn fetch_report_on<'c, E>(exec: E, id: i64) -> ApiResult<Value>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    let row = sqlx::query(&format!("{REPORT_SELECT} WHERE a.id=? GROUP BY a.id"))
        .bind(id).fetch_optional(exec).await?
        .ok_or_else(|| ApiError::not_found("operator not found"))?;
    Ok(row_report(&row))
}

async fn fetch_report(pool: &SqlitePool, id: i64) -> ApiResult<Value> {
    fetch_report_on(pool, id).await
}

pub async fn detail(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                    Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    let pool = state.pool().await;
    Ok(Json(fetch_report(&pool, id).await?))
}

#[derive(Deserialize, Default)]
pub struct OperatorBody {
    pub username: Option<String>,
    pub password: Option<String>,
    pub role: Option<String>,
    pub enabled: Option<bool>,
    pub quota_volume_bytes: Option<i64>,
    pub quota_volume_gb: Option<f64>,
    pub quota_users: Option<i64>,
    #[serde(default, deserialize_with = "crate::users::de_present_flextime")]
    pub credit_expires_at: Option<Option<FlexTime>>,
}

fn validate_role(role: &str) -> ApiResult<()> {
    if auth::is_role(role) { Ok(()) } else { Err(ApiError::bad("role must be owner|admin|operator|viewer")) }
}
fn quota_bytes(body: &OperatorBody) -> Option<i64> {
    body.quota_volume_bytes
        .or_else(|| body.quota_volume_gb.map(|gb| (gb * 1024.0 * 1024.0 * 1024.0) as i64))
}
fn validate_quotas(body: &OperatorBody) -> ApiResult<()> {
    if body.quota_volume_bytes.is_some_and(|q| q < 0) {
        return Err(ApiError::bad("invalid quota_volume_bytes"));
    }
    if body.quota_volume_gb.is_some_and(|gb| !gb.is_finite() || gb < 0.0 || gb > 1_000_000.0) {
        return Err(ApiError::bad("invalid quota_volume_gb"));
    }
    if body.quota_users.is_some_and(|q| !(0..=1_000_000).contains(&q)) {
        return Err(ApiError::bad("invalid quota_users"));
    }
    Ok(())
}

pub async fn create(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                    Json(body): Json<OperatorBody>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    let username = body.username.as_deref().unwrap_or("").trim().to_string();
    auth::validate_admin_username(&username)?;
    let password = body.password.as_deref().unwrap_or("");
    auth::validate_admin_password(password)?;
    let role = body.role.as_deref().unwrap_or("operator");
    validate_role(role)?;
    validate_quotas(&body)?;
    let pool = state.pool().await;
    let hash = auth::hash_password(password)?;
    let mut tx = begin_immediate(&pool).await?;
    let id = sqlx::query(
        "INSERT INTO admins(username,password_hash,created_at,role,enabled,\
                            quota_volume_bytes,quota_users,credit_expires_at,created_by) \
         VALUES(?,?,?,?,?,?,?,?,?)")
        .bind(&username).bind(hash).bind(now()).bind(role)
        .bind(body.enabled.unwrap_or(true) as i64)
        .bind(quota_bytes(&body).unwrap_or(0)).bind(body.quota_users.unwrap_or(0))
        .bind(body.credit_expires_at.flatten().map(|f| f.0)).bind(ctx.admin_id)
        .execute(&mut *tx).await?.last_insert_rowid();
    audit::log_on(&mut *tx, Some(ctx.admin_id), "operator.create", &username, role).await?;
    tx.commit().await?;
    audit::log_event(&pool, "INFO", "operators", "", &username, &ctx.username,
        "operator_created", &format!("operator {username} created ({role})"), "").await;
    telegram::notify_event(&state, "operator",
        format!("♟ حساب پنل جدید ساخته شد: {username} ({role})")).await;
    Ok(Json(fetch_report(&pool, id).await?))
}

async fn owner_count_on<'c, E>(exec: E) -> ApiResult<i64>
where E: sqlx::Executor<'c, Database = sqlx::Sqlite> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM admins WHERE role='owner' AND enabled=1")
        .fetch_one(exec).await?)
}

pub async fn update(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                    Path(id): Path<i64>, Json(body): Json<OperatorBody>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    validate_quotas(&body)?;
    if let Some(role) = &body.role { validate_role(role)?; }
    if let Some(name) = &body.username { auth::validate_admin_username(name)?; }
    let pool = state.pool().await;
    let mut tx = begin_immediate(&pool).await?;
    let current = fetch_report_on(&mut *tx, id).await?;
    let cur_role = current["role"].as_str().unwrap_or("").to_string();
    let new_role = body.role.clone().unwrap_or_else(|| cur_role.clone());
    let user_count = current["user_count"].as_i64().unwrap_or(0);
    // Guards: never lock the panel out of its last enabled owner, never
    // demote/disable yourself, viewers cannot own users.
    if id == ctx.admin_id && (new_role != "owner" || body.enabled == Some(false)) {
        return Err(ApiError::bad("you cannot demote or disable yourself"));
    }
    if cur_role == "owner" && (new_role != "owner" || body.enabled == Some(false))
        && owner_count_on(&mut *tx).await? <= 1 {
        return Err(ApiError::bad("cannot remove the last enabled owner"));
    }
    if new_role == "viewer" && user_count > 0 {
        return Err(ApiError::conflict("account owns users; reassign or delete them before making it a viewer"));
    }
    if let Some(q) = quota_bytes(&body) {
        let allocated = current["allocated_volume_bytes"].as_i64().unwrap_or(0);
        if q > 0 && q < allocated {
            return Err(ApiError::conflict("quota is below already allocated volume"));
        }
        if q > 0 && current["has_unlimited_users"].as_bool().unwrap_or(false) && new_role != "owner" {
            return Err(ApiError::conflict("account has unlimited-volume users; set finite limits first"));
        }
    }
    if let Some(qu) = body.quota_users {
        if qu > 0 && qu < user_count {
            return Err(ApiError::conflict("quota_users is below current user count"));
        }
    }
    if let Some(name) = &body.username {
        sqlx::query("UPDATE admins SET username=? WHERE id=?")
            .bind(name.trim()).bind(id).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE admins SET role=? WHERE id=?").bind(&new_role).bind(id).execute(&mut *tx).await?;
    if let Some(en) = body.enabled {
        sqlx::query("UPDATE admins SET enabled=? WHERE id=?").bind(en as i64).bind(id).execute(&mut *tx).await?;
        if !en {
            sqlx::query("DELETE FROM sessions WHERE admin_id=?").bind(id).execute(&mut *tx).await?;
        }
    }
    if let Some(q) = quota_bytes(&body) {
        sqlx::query("UPDATE admins SET quota_volume_bytes=? WHERE id=?").bind(q).bind(id).execute(&mut *tx).await?;
    }
    if let Some(qu) = body.quota_users {
        sqlx::query("UPDATE admins SET quota_users=? WHERE id=?").bind(qu).bind(id).execute(&mut *tx).await?;
    }
    match body.credit_expires_at {
        Some(Some(exp)) => {
            sqlx::query("UPDATE admins SET credit_expires_at=? WHERE id=?")
                .bind(exp.0).bind(id).execute(&mut *tx).await?;
        }
        Some(None) => {
            sqlx::query("UPDATE admins SET credit_expires_at=NULL WHERE id=?")
                .bind(id).execute(&mut *tx).await?;
        }
        None => {}
    }
    audit::log_on(&mut *tx, Some(ctx.admin_id), "operator.update",
        current["username"].as_str().unwrap_or(""), &new_role).await?;
    tx.commit().await?;
    Ok(Json(fetch_report(&pool, id).await?))
}

async fn set_enabled(state: &AppState, ctx: &AdminCtx, id: i64, enabled: bool)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    if id == ctx.admin_id && !enabled {
        return Err(ApiError::bad("you cannot disable yourself"));
    }
    let pool = state.pool().await;
    let mut tx = begin_immediate(&pool).await?;
    let current = fetch_report_on(&mut *tx, id).await?;
    if !enabled && current["role"].as_str() == Some("owner") && owner_count_on(&mut *tx).await? <= 1 {
        return Err(ApiError::bad("cannot disable the last enabled owner"));
    }
    sqlx::query("UPDATE admins SET enabled=? WHERE id=?").bind(enabled as i64).bind(id)
        .execute(&mut *tx).await?;
    if !enabled {
        sqlx::query("DELETE FROM sessions WHERE admin_id=?").bind(id).execute(&mut *tx).await?;
    }
    audit::log_on(&mut *tx, Some(ctx.admin_id),
        if enabled { "operator.enable" } else { "operator.disable" },
        current["username"].as_str().unwrap_or(""), "").await?;
    tx.commit().await?;
    audit::log_event(&pool, if enabled { "INFO" } else { "WARN" }, "operators", "",
        current["username"].as_str().unwrap_or(""), &ctx.username,
        if enabled { "operator_enabled" } else { "operator_disabled" },
        &format!("operator {} {}", current["username"].as_str().unwrap_or(""),
                 if enabled { "enabled" } else { "disabled" }), "").await;
    if !enabled {
        telegram::notify_event(&state, "operator",
            format!("♟ حساب پنل غیرفعال شد: {}", current["username"].as_str().unwrap_or(""))).await;
    }
    Ok(Json(fetch_report(&pool, id).await?))
}
pub async fn enable(State(s): State<AppState>, Extension(c): Extension<AdminCtx>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>> { set_enabled(&s, &c, id, true).await }
pub async fn disable(State(s): State<AppState>, Extension(c): Extension<AdminCtx>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>> { set_enabled(&s, &c, id, false).await }

pub async fn delete(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                    Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    if id == ctx.admin_id { return Err(ApiError::bad("you cannot delete yourself")); }
    let pool = state.pool().await;
    let mut tx = begin_immediate(&pool).await?;
    let current = fetch_report_on(&mut *tx, id).await?;
    if current["user_count"].as_i64().unwrap_or(0) > 0 {
        return Err(ApiError::conflict("account still owns users; delete or reassign them first"));
    }
    if current["role"].as_str() == Some("owner") && owner_count_on(&mut *tx).await? <= 1 {
        return Err(ApiError::bad("cannot delete the last enabled owner"));
    }
    sqlx::query("DELETE FROM admins WHERE id=?").bind(id).execute(&mut *tx).await?;
    audit::log_on(&mut *tx, Some(ctx.admin_id), "operator.delete",
        current["username"].as_str().unwrap_or(""), "").await?;
    tx.commit().await?;
    audit::log_event(&pool, "WARN", "operators", "",
        current["username"].as_str().unwrap_or(""), &ctx.username,
        "operator_deleted",
        &format!("operator {} deleted", current["username"].as_str().unwrap_or("")), "").await;
    telegram::notify_event(&state, "operator",
        format!("♟ حساب پنل حذف شد: {}", current["username"].as_str().unwrap_or(""))).await;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct ResetPasswordBody { pub password: String }
pub async fn reset_password(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
                            Path(id): Path<i64>, Json(body): Json<ResetPasswordBody>)
    -> ApiResult<Json<Value>>
{
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    auth::validate_admin_password(&body.password)?;
    let pool = state.pool().await;
    let mut tx = begin_immediate(&pool).await?;
    let current = fetch_report_on(&mut *tx, id).await?;
    let hash = auth::hash_password(&body.password)?;
    sqlx::query("UPDATE admins SET password_hash=? WHERE id=?").bind(hash).bind(id)
        .execute(&mut *tx).await?;
    // Force re-login everywhere with the new password.
    sqlx::query("DELETE FROM sessions WHERE admin_id=?").bind(id).execute(&mut *tx).await?;
    audit::log_on(&mut *tx, Some(ctx.admin_id), "operator.reset_password",
        current["username"].as_str().unwrap_or(""), "").await?;
    tx.commit().await?;
    telegram::notify_event(&state, "operator",
        format!("♟ رمز حساب پنل بازنشانی شد: {}", current["username"].as_str().unwrap_or(""))).await;
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn volume_quota_math() {
        assert!(check_volume_quota(0, 999, 0).is_ok()); // unlimited quota
        assert!(check_volume_quota(1000, 600, 400).is_ok());
        assert!(check_volume_quota(1000, 600, 401).is_err());
        assert!(check_volume_quota(1000, 0, 0).is_err()); // unlimited user, finite quota
        assert!(check_volume_quota(1000, 1000, 1).is_err());
    }
    #[test]
    fn user_count_and_credit() {
        assert!(check_user_count_quota(0, 100).is_ok());
        assert!(check_user_count_quota(2, 1).is_ok());
        assert!(check_user_count_quota(2, 2).is_err());
        assert!(!credit_expired(None, 100));
        assert!(!credit_expired(Some(0), 100));
        assert!(!credit_expired(Some(101), 100));
        assert!(credit_expired(Some(100), 100));
        assert!(credit_expired(Some(99), 100));
    }
}
