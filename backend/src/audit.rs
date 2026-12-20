use crate::{now, ApiResult};
use axum::{extract::{Query, State}, Extension, Json};
use serde::Deserialize;
use sqlx::{Row, SqlitePool};

pub async fn log(pool: &SqlitePool, admin_id: Option<i64>, action: &str, target: &str, detail: &str) {
    let _ = sqlx::query("INSERT INTO audit_log(admin_id,action,target,detail,created_at) VALUES(?,?,?,?,?)")
        .bind(admin_id).bind(action).bind(target).bind(detail).bind(now())
        .execute(pool).await;
}

#[derive(Deserialize)]
pub struct ListQ {
    pub limit: Option<i64>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub search: Option<String>,
}

pub async fn list(State(state): State<crate::AppState>,
                  Extension(ctx): Extension<crate::auth::AdminCtx>, Query(q): Query<ListQ>)
    -> ApiResult<Json<serde_json::Value>>
{
    if !ctx.is_full() {
        return Err(crate::ApiError::forbidden("audit is owner/admin only"));
    }
    let pool = state.pool().await;
    let per_page = q.per_page.or(q.limit).unwrap_or(100).clamp(1, 500);
    let page = q.page.unwrap_or(1).max(1);
    let offset = (page - 1) * per_page;
    let search = q.search.as_deref().map(str::trim).filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));
    let where_sql = if search.is_some() {
        " WHERE (a.action LIKE ? OR a.target LIKE ? OR a.detail LIKE ?)"
    } else { "" };

    let count_sql = format!("SELECT COUNT(*) FROM audit_log a{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(pat) = &search {
        count_q = count_q.bind(pat).bind(pat).bind(pat);
    }
    let total: i64 = count_q.fetch_one(&pool).await?;

    let list_sql = format!(
        "SELECT a.id AS id, a.admin_id AS admin_id, adm.username AS actor, \
                a.action AS action, a.target AS target, a.detail AS detail, \
                a.created_at AS created_at \
         FROM audit_log a LEFT JOIN admins adm ON adm.id = a.admin_id{where_sql} \
         ORDER BY a.id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&list_sql);
    if let Some(pat) = &search {
        query = query.bind(pat).bind(pat).bind(pat);
    }
    let rows = query.bind(per_page).bind(offset).fetch_all(&pool).await?;
    let items: Vec<_> = rows.iter().map(|r| {
        let detail: String = r.get("detail");
        let target: String = r.get("target");
        serde_json::json!({
            "id": r.get::<i64,_>("id"), "admin_id": r.get::<Option<i64>,_>("admin_id"),
            "actor": r.get::<Option<String>,_>("actor"),
            "type": r.get::<String,_>("action"), "action": r.get::<String,_>("action"),
            "target": target,
            "message": if detail.is_empty() { target.clone() } else { detail.clone() },
            "detail": detail, "created_at": r.get::<i64,_>("created_at"),
        })
    }).collect();
    Ok(Json(serde_json::json!({"items": items, "total": total,
                               "page": page, "per_page": per_page})))
}
