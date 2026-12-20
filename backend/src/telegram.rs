//! Telegram Bot API notifications. Token/chat id live in settings
//! (token masked on API read). No token configured => notify() is a no-op.
use crate::{audit, auth::AdminCtx, settings, ApiError, ApiResult, AppState};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn api_url(token: &str, method: &str) -> String {
    format!("https://api.telegram.org/bot{token}/{method}")
}
pub fn send_message_payload(chat_id: &str, text: &str) -> Value {
    json!({"chat_id": chat_id, "text": text, "disable_web_page_preview": true})
}

/// Send one message via the Bot API. Errors are returned, never panicked.
pub async fn send_message(token: &str, chat_id: &str, text: &str) -> Result<(), String> {
    if token.is_empty() || chat_id.is_empty() {
        return Err("telegram not configured".into());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build().map_err(|e| e.to_string())?;
    let resp = client.post(api_url(token, "sendMessage"))
        .json(&send_message_payload(chat_id, text))
        .send().await.map_err(|e| e.to_string())?;
    if resp.status().is_success() { Ok(()) }
    else { Err(format!("telegram API HTTP {}", resp.status())) }
}

/// Fire-and-forget notify hook (user created / expiry / backup / failure...).
/// No-op when not configured; never blocks the caller on network failure.
pub async fn notify(state: &AppState, text: String) {
    notify_event(state, "backup", text).await;
}

/// Notify respecting the Stage-6 per-event preference toggles.
/// Returns true when the event is enabled (message queued or telegram
/// simply not configured — callers use this for dedupe markers so a
/// disabled event is not marked as notified).
pub async fn notify_event(state: &AppState, event: &str, text: String) -> bool {
    let pool = state.pool().await;
    let map = settings::get_all(&pool).await;
    if !settings::notify_enabled(&map, event) { return false; }
    let token = settings::telegram_token(&pool).await;
    let chat_id = settings::get(&pool, "telegram_chat_id").await;
    if token.is_empty() || chat_id.is_empty() { return true; }
    tokio::spawn(async move {
        if let Err(e) = send_message(&token, &chat_id, &text).await {
            tracing::warn!("telegram notify failed: {e}");
        }
    });
    true
}

#[derive(Deserialize)]
pub struct TestBody { pub text: Option<String> }

pub async fn test_send(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>,
    Json(body): Json<TestBody>,
) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let token = settings::telegram_token(&pool).await;
    let chat_id = settings::get(&pool, "telegram_chat_id").await;
    if token.is_empty() || chat_id.is_empty() {
        return Err(ApiError::bad("telegram token/chat_id not configured"));
    }
    let text = body.text.unwrap_or_else(|| "✅ پیام آزمایشی وایرون".into());
    send_message(&token, &chat_id, &text).await.map_err(ApiError::bad)?;
    audit::log(&pool, Some(ctx.admin_id), "telegram.test", "", "").await;
    Ok(Json(json!({"ok": true})))
}

pub async fn status(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let token = settings::telegram_token(&pool).await;
    let chat_id = settings::get(&pool, "telegram_chat_id").await;
    Ok(Json(json!({"configured": !token.is_empty() && !chat_id.is_empty(),
                   "telegram_token": settings::mask(&token), "telegram_chat_id": chat_id})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn payload_and_url() {
        assert_eq!(api_url("T", "sendMessage"), "https://api.telegram.org/botT/sendMessage");
        let p = send_message_payload("123", "hi");
        assert_eq!(p["chat_id"], "123"); assert_eq!(p["text"], "hi");
    }
    #[tokio::test]
    async fn unconfigured_send_errors_without_network() {
        assert!(send_message("", "", "x").await.is_err());
    }
}
