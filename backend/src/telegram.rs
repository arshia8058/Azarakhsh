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

/// Sanitize an error string so the bot token can never leak through
/// it. reqwest errors embed the request URL — which contains the
/// token (`/bot<token>/sendMessage`) — so callers must pass errors
/// through `without_url()` AND this redaction (defense in depth).
pub fn sanitize_error(token: &str, message: &str) -> String {
    let without_token = if token.is_empty() {
        message.to_string()
    } else {
        message.replace(token, "[redacted]")
    };
    audit::redact_secrets(&without_token)
}

/// Send one message via the Bot API. Errors are returned, never
/// panicked, and never contain the bot token.
pub async fn send_message(token: &str, chat_id: &str, text: &str) -> Result<(), String> {
    if token.is_empty() || chat_id.is_empty() {
        return Err("telegram not configured".into());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build().map_err(|e| sanitize_error(token, &e.without_url().to_string()))?;
    let resp = client.post(api_url(token, "sendMessage"))
        .json(&send_message_payload(chat_id, text))
        .send().await
        .map_err(|e| sanitize_error(token, &e.without_url().to_string()))?;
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
    let event = event.to_string();
    let text = format!("🟢 آذرخش (AZARAKHSH)\n{text}");
    tokio::spawn(async move {
        if let Err(e) = send_message(&token, &chat_id, &text).await {
            // e is already token-free (sanitize_error); redact again
            // at the log boundary regardless.
            let e = audit::redact_secrets(&e);
            tracing::warn!("telegram notify failed: {e}");
            audit::log_event(&pool, "ERROR", "telegram", "", "", "",
                "telegram_notify_failed",
                &format!("telegram notify ({event}) failed: {e}"), "").await;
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
    let text = body.text.unwrap_or_else(|| "✅ پیام آزمایشی آذرخش".into());
    if let Err(e) = send_message(&token, &chat_id, &text).await {
        let e = sanitize_error(&token, &e);
        audit::log_event(&pool, "ERROR", "telegram", "", "", &ctx.username,
            "telegram_test_failed", &format!("telegram test failed: {e}"), "").await;
        return Err(ApiError::bad(e));
    }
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
    #[test]
    fn error_sanitization_never_leaks_token() {
        let token = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345";
        let raw = format!(
            "error sending request for url (https://api.telegram.org/bot{token}/sendMessage): timed out");
        let out = sanitize_error(token, &raw);
        assert!(!out.contains(token), "{out}");
        assert!(!out.contains("AAEabcdefghijklmnopqrstuvwxyz"), "{out}");
        // Even a bare token in an unrelated message is redacted.
        assert!(!sanitize_error(token, &format!("failed {token}")).contains("AAE"));
    }
}
