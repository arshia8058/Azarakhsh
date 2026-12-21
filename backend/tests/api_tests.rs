//! API tests via tower oneshot — no sockets, no server, no proxy processes.
use axum::{body::Body, http::{Request, StatusCode}, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::path::PathBuf;
use tower::ServiceExt;

struct TestApp { app: Router, dir: PathBuf, state: vireon::AppState }
impl Drop for TestApp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.dir); } }

async fn test_app() -> TestApp { test_app_with_log(None).await }

async fn test_app_with_log(log_file: Option<PathBuf>) -> TestApp {
    let dir = std::env::temp_dir().join(format!("vireon-test-{}-{}",
        std::process::id(), vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let mut state = vireon::make_state(dir.join("test.db"), dir.join("backups")).await.unwrap();
    if let Some(lf) = log_file { state.log_file = Some(lf); }
    TestApp { app: vireon::build_app(state.clone()), dir, state }
}

struct Resp { status: StatusCode, body: Value, text: String, headers: axum::http::HeaderMap }

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>,
              cookie: Option<&str>, csrf: Option<&str>) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie { builder = builder.header("cookie", c); }
    if let Some(t) = csrf { builder = builder.header("x-csrf-token", t); }
    let req = match body {
        Some(b) => builder.header("content-type", "application/json")
            .body(Body::from(b.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 4_000_000).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, body, text, headers }
}

async fn call_accept(app: &Router, uri: &str, accept: &str) -> Resp {
    let req = Request::builder().method("GET").uri(uri)
        .header("accept", accept).body(Body::empty()).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 4_000_000).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, body, text, headers }
}


/// Telemetry ingest/ack call with the agent token header (no session).
async fn call_ingest(app: &Router, uri: &str, body: Value, token: Option<&str>) -> Resp {
    let mut builder = Request::builder().method("POST").uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token { builder = builder.header("x-vireon-ingest-token", t); }
    let req = builder.body(Body::from(body.to_string())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 4_000_000).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, body, text, headers }
}

async fn rotate_telemetry_token(app: &Router, c: Option<&str>, s: Option<&str>) -> String {
    let r = call(app, "POST", "/api/telemetry/token/rotate", None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "rotate: {}", r.text);
    assert_eq!(r.body["shown_once"], true);
    r.body["token"].as_str().unwrap().to_string()
}

fn session_cookie(r: &Resp) -> String {
    let raw = r.headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(raw.contains("HttpOnly"), "cookie must be HttpOnly: {raw}");
    assert!(raw.contains("SameSite"), "cookie must set SameSite: {raw}");
    raw.split(';').next().unwrap().to_string()
}

/// Setup admin, return (cookie, csrf).
async fn setup_admin(app: &Router) -> (String, String) {
    let r = call(app, "POST", "/api/auth/setup",
        Some(json!({"username": "admin", "password": "password123"})), None, None).await;
    assert_eq!(r.status, StatusCode::OK, "setup: {}", r.text);
    (session_cookie(&r), r.body["csrf_token"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn auth_flow_setup_login_logout_and_rate_limit() {
    let t = test_app().await;
    let r = call(&t.app, "GET", "/api/auth/status", None, None, None).await;
    assert_eq!(r.body["setup_required"], true);
    let (cookie, csrf) = setup_admin(&t.app).await;

    // Second setup must be refused
    let r = call(&t.app, "POST", "/api/auth/setup",
        Some(json!({"username": "evil", "password": "password123"})), None, None).await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    let r = call(&t.app, "GET", "/api/auth/me", None, Some(&cookie), None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["admin"]["username"], "admin");
    assert_eq!(r.body["csrf_token"], csrf);

    // Logout (needs CSRF), then me is unauthorized
    let r = call(&t.app, "POST", "/api/auth/logout", None, Some(&cookie), Some(&csrf)).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", "/api/auth/me", None, Some(&cookie), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Wrong password, then correct login
    let r = call(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "wrong-password"})), None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})), None, None).await;
    assert_eq!(r.status, StatusCode::OK, "login: {}", r.text);
    let _ = session_cookie(&r);

    // Rate limit: 5 failures -> 429 even with correct password
    for _ in 0..5 {
        let r = call(&t.app, "POST", "/api/auth/login",
            Some(json!({"username": "admin", "password": "nope-nope"})), None, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = call(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})), None, None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn unauthorized_and_csrf_rejection() {
    let t = test_app().await;
    for uri in ["/api/users", "/api/dashboard", "/api/settings", "/api/backup", "/api/audit"] {
        let r = call(&t.app, "GET", uri, None, None, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let (cookie, _csrf) = setup_admin(&t.app).await;
    // Mutation without CSRF token -> 403
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "alice"})), Some(&cookie), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "alice"})), Some(&cookie), Some("bogus")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn user_crud_bulk_search_extend_volume() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));

    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "alice", "days": 30, "volume_gb": 10})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let alice = r.body["id"].as_i64().unwrap();
    assert_eq!(r.body["status"], "active");
    assert!(r.body["subscription_token"].as_str().unwrap().len() >= 32);
    let exp1 = r.body["expires_at"].as_i64().unwrap();
    assert_eq!(r.body["volume_limit_bytes"].as_i64().unwrap(), 10 * 1024 * 1024 * 1024);

    // Duplicate username -> 409
    let r = call(&t.app, "POST", "/api/users", Some(json!({"username": "alice"})), c, s).await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    for name in ["bob", "carol"] {
        let r = call(&t.app, "POST", "/api/users", Some(json!({"username": name})), c, s).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    // Search / filter
    let r = call(&t.app, "GET", "/api/users?search=ali", None, c, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    // total reflects the active filter (pagination-correct)
    assert_eq!(r.body["total"], 1);
    let r = call(&t.app, "GET", "/api/users", None, c, None).await;
    assert_eq!(r.body["total"], 3);

    // Extend + add volume
    let r = call(&t.app, "POST", &format!("/api/users/{alice}/extend"),
        Some(json!({"days": 10})), c, s).await;
    assert_eq!(r.body["expires_at"].as_i64().unwrap(), exp1 + 10 * 86400);
    let r = call(&t.app, "POST", &format!("/api/users/{alice}/add-volume"),
        Some(json!({"gb": 5})), c, s).await;
    assert_eq!(r.body["volume_limit_bytes"].as_i64().unwrap(), 15 * 1024 * 1024 * 1024);

    // Disable / enable / detail
    let r = call(&t.app, "POST", &format!("/api/users/{alice}/disable"), None, c, s).await;
    assert_eq!(r.body["status"], "disabled");
    let r = call(&t.app, "GET", "/api/users?enabled=false", None, c, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    let r = call(&t.app, "POST", &format!("/api/users/{alice}/enable"), None, c, s).await;
    assert_eq!(r.body["status"], "active");
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, c, None).await;
    assert_eq!(r.body["protocols"].as_array().unwrap().len(), 6);
    assert_eq!(r.body["subscription"]["exists"], true);

    // Links for the 6 link-based protocols
    let r = call(&t.app, "GET", &format!("/api/users/{alice}/links"), None, c, None).await;
    let links = r.body["links"].as_object().unwrap();
    assert_eq!(links.len(), 6, "{links:?}");
    assert!(links["vless"].as_str().unwrap().starts_with("vless://"));
    assert!(links["mtproto"].as_str().unwrap().starts_with("tg://proxy?"));

    // Bulk disable then delete
    let r = call(&t.app, "GET", "/api/users", None, c, None).await;
    let ids: Vec<i64> = r.body["items"].as_array().unwrap()
        .iter().map(|u| u["id"].as_i64().unwrap()).collect();
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"action": "disable", "ids": ids})), c, s).await;
    assert_eq!(r.body["affected"], 3);
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"action": "delete", "ids": ids})), c, s).await;
    assert_eq!(r.body["affected"], 3);
    let r = call(&t.app, "GET", "/api/users", None, c, None).await;
    assert_eq!(r.body["total"], 0);
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, c, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn subscription_output_revoke_rotate() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "dave", "days": 30, "volume_gb": 2})), c, s).await;
    let id = r.body["id"].as_i64().unwrap();
    let token = r.body["subscription_token"].as_str().unwrap().to_string();

    // Public sub: base64 lines + userinfo header
    let r = call(&t.app, "GET", &format!("/sub/{token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let header = r.headers.get("subscription-userinfo").unwrap().to_str().unwrap().to_string();
    assert!(header.contains("upload=0"), "{header}");
    assert!(header.contains(&format!("total={}", 2i64 * 1024 * 1024 * 1024)), "{header}");
    assert!(header.contains("expire="), "{header}");
    let decoded = String::from_utf8(B64.decode(r.text.trim()).unwrap()).unwrap();
    for prefix in ["vless://", "vmess://", "trojan://", "ss://", "wireguard://", "tg://proxy?"] {
        assert!(decoded.contains(prefix), "missing {prefix} in:\n{decoded}");
    }
    // Smart headers: title with base64: prefix + update interval,
    // so clients show remaining volume/time and auto-refresh.
    let title = r.headers.get("profile-title").unwrap().to_str().unwrap().to_string();
    assert!(title.starts_with("base64:"), "{title}");
    let title = String::from_utf8(B64.decode(&title["base64:".len()..]).unwrap()).unwrap();
    assert!(title.contains("dave"), "{title}");
    assert_eq!(r.headers.get("profile-update-interval").unwrap(), "12");
    // Clash + sing-box formats carry the same headers and proxies.
    let r = call(&t.app, "GET", &format!("/sub/{token}?format=clash"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.contains_key("subscription-userinfo"));
    for needle in ["proxies:", "type: vless", "type: vmess", "type: trojan",
                   "type: ss", "proxy-groups:", "MATCH,Vireon"] {
        assert!(r.text.contains(needle), "clash missing {needle}:\n{}", r.text);
    }
    let r = call(&t.app, "GET", &format!("/sub/{token}?format=singbox"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.contains_key("subscription-userinfo"));
    let cfg: Value = serde_json::from_str(&r.text).unwrap();
    let types: Vec<&str> = cfg["outbounds"].as_array().unwrap().iter()
        .filter_map(|o| o["type"].as_str()).collect();
    for ty in ["selector", "vless", "vmess", "trojan", "shadowsocks"] {
        assert!(types.contains(&ty), "singbox missing {ty}: {types:?}");
    }
    // Subscription page: one-tap app import buttons with deep links.
    let r = call(&t.app, "GET", &format!("/sub/{token}?format=html"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    for needle in ["ورود خودکار به برنامه", "v2rayng://install-sub?url=",
                   "hiddify://import/", "streisand://import/",
                   "shadowrocket://add/sub://", "happ://add/",
                   "clashmeta://install-config?url=",
                   "sing-box://import-remote-profile?url="] {
        assert!(r.text.contains(needle), "page missing {needle}");
    }
    // Public info JSON
    let r = call(&t.app, "GET", &format!("/api/sub/{token}/info"), None, None, None).await;
    assert_eq!(r.body["username"], "dave");
    assert_eq!(r.body["status"], "active");

    // Revoke -> 404; rotate -> new token works, old stays dead
    let r = call(&t.app, "POST", &format!("/api/users/{id}/subscription/revoke"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", &format!("/sub/{token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&t.app, "POST", &format!("/api/users/{id}/subscription/rotate"), None, c, s).await;
    let token2 = r.body["token"].as_str().unwrap().to_string();
    assert_ne!(token, token2);
    let r = call(&t.app, "GET", &format!("/sub/{token2}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", &format!("/sub/{token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Disabled user -> 403 with userinfo header
    call(&t.app, "POST", &format!("/api/users/{id}/disable"), None, c, s).await;
    let r = call(&t.app, "GET", &format!("/sub/{token2}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.headers.contains_key("subscription-userinfo"));
}

#[tokio::test]
async fn protocols_settings_dashboard_backup_restore() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    call(&t.app, "POST", "/api/users", Some(json!({"username": "erin", "days": 5})), c, s).await;
    call(&t.app, "POST", "/api/users", Some(json!({"username": "frank"})), c, s).await;

    // Protocol list + server configs for all 6
    let r = call(&t.app, "GET", "/api/protocols", None, c, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 6);
    for proto in ["vless", "vmess", "trojan", "shadowsocks", "wireguard", "mtproto"] {
        let r = call(&t.app, "GET", &format!("/api/protocols/{proto}/server-config"), None, c, None).await;
        assert_eq!(r.status, StatusCode::OK, "{proto}: {}", r.text);
        assert_eq!(r.body["config"]["type"], proto);
        assert!(r.body["config"]["listen_port"].as_i64().unwrap() > 0);
    }
    // WG private key must be masked
    let r = call(&t.app, "GET", "/api/protocols/wireguard/server-config", None, c, None).await;
    assert_eq!(r.body["config"]["private_key"], "***");
    // Validate endpoint + service dry-run (no process execution)
    let r = call(&t.app, "POST", "/api/protocols/validate",
        Some(json!({"protocol": "trojan", "link": "trojan://pw@example.com:8444#x"})), c, s).await;
    assert_eq!(r.body["link"]["valid"], true);
    let r = call(&t.app, "POST", "/api/protocols/vless/service",
        Some(json!({"action": "restart", "dry_run": true})), c, s).await;
    assert_eq!(r.body["argv"], json!(["systemctl", "restart", "vireon-singbox"]));
    let r = call(&t.app, "POST", "/api/protocols/vless/service",
        Some(json!({"action": "restart; rm -rf /", "dry_run": true})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Settings: telegram token masked on read
    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"host": "vpn.example.com", "ports": {"vless": 10443},
                    "telegram_token": "123456:SECRETTOKEN", "telegram_chat_id": "999"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["host"], "vpn.example.com");
    assert_eq!(r.body["ports"]["vless"], 10443);
    assert!(!r.text.contains("SECRETTOKEN"), "token leaked: {}", r.text);
    assert_eq!(r.body["telegram_token_set"], true);
    let r = call(&t.app, "GET", "/api/settings", None, c, None).await;
    assert!(!r.text.contains("SECRETTOKEN"));
    // Links now use new host/port
    let r = call(&t.app, "GET", "/api/users?search=erin", None, c, None).await;
    let erin = r.body["items"][0]["id"].as_i64().unwrap();
    let r = call(&t.app, "GET", &format!("/api/users/{erin}/links"), None, c, None).await;
    assert!(r.body["links"]["vless"].as_str().unwrap().contains("@vpn.example.com:10443"));

    // Dashboard counts (real DB)
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.body["users"]["total"], 2);
    assert_eq!(r.body["users"]["enabled"], 2);
    assert!(r.body["recent_events"].as_array().unwrap().len() >= 2);
    assert!(r.body["server"]["memory"]["total_bytes"].as_u64().unwrap() > 0);

    // Server stats + health
    let r = call(&t.app, "GET", "/api/servers/stats", None, c, None).await;
    assert!(r.body["uptime_seconds"].as_i64().unwrap() > 0);
    let r = call(&t.app, "GET", "/api/health", None, None, None).await;
    assert_eq!(r.body["status"], "ok");

    // Backup -> delete user -> restore roundtrip
    let r = call(&t.app, "POST", "/api/backup", None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let backup_id = r.body["id"].as_i64().unwrap();
    assert!(r.body["size_bytes"].as_i64().unwrap() > 0);
    let r = call(&t.app, "POST", &format!("/api/backup/{backup_id}/validate"), None, c, s).await;
    assert_eq!(r.body["valid"], true);
    let r = call(&t.app, "DELETE", &format!("/api/users/{erin}"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", "/api/users", None, c, None).await;
    assert_eq!(r.body["total"], 1);
    let r = call(&t.app, "POST", &format!("/api/backup/{backup_id}/restore"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "restore: {}", r.text);
    let r = call(&t.app, "GET", "/api/users?search=erin", None, c, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1, "erin must be back after restore");
    // Session survived restore (admin/session rows were in the backup)
    let r = call(&t.app, "GET", "/api/backup", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body["items"].as_array().unwrap().is_empty());

    // Audit log has entries
    let r = call(&t.app, "GET", "/api/audit?limit=5", None, c, None).await;
    assert!(!r.body["items"].as_array().unwrap().is_empty());

    // Telegram test without config -> 400 (clear token first; no network call)
    call(&t.app, "PUT", "/api/settings",
        Some(json!({"telegram_token": "", "telegram_chat_id": ""})), c, s).await;
    let r = call(&t.app, "POST", "/api/telegram/test", Some(json!({})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

// ---------- integration pass: frontend/installer alignment ----------

#[tokio::test]
async fn healthz_and_frontend_aliases() {
    // Log file that does not exist -> empty list + note.
    let missing_log = std::env::temp_dir().join(format!("vireon-no-log-{}", vireon::random_hex(6)));
    let t = test_app_with_log(Some(missing_log)).await;

    // Public healthz, no auth.
    let r = call(&t.app, "GET", "/healthz", None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text.trim(), "ok");

    // Aliases are protected like the canonical routes.
    for uri in ["/api/backups", "/api/subscriptions", "/api/server",
                "/api/server/health", "/api/server/logs"] {
        let r = call(&t.app, "GET", uri, None, None, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{uri}");
    }

    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "ivan", "days": 30})), c, s).await;
    let user_id = r.body["id"].as_i64().unwrap();
    let old_token = r.body["subscription_token"].as_str().unwrap().to_string();

    // Subscriptions list: current link revealed (encrypted copy) so
    // copy/QR work without rotating; raw token/hash never exposed.
    let r = call(&t.app, "GET", "/api/subscriptions", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let sub = &items[0];
    assert_eq!(sub["user_id"], user_id);
    assert_eq!(sub["user_name"], "ivan");
    assert_eq!(sub["status"], "active");
    assert!(sub["updated_at"].as_i64().unwrap() > 0);
    assert!(sub.get("token").is_none() && sub.get("token_hash").is_none()
        && sub.get("token_encrypted").is_none(), "list must not leak token/hash: {sub}");
    assert_eq!(sub["url"], format!("/sub/{old_token}"),
        "existing link must be revealable without rotate: {sub}");
    assert_eq!(sub["link_revealable"], true);
    let sub_id = sub["id"].as_i64().unwrap();

    // Rotate by subscription id returns the new url once; old token dies.
    let r = call(&t.app, "POST", &format!("/api/subscriptions/{sub_id}/rotate"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let url = r.body["url"].as_str().unwrap().to_string();
    assert!(url.starts_with("/sub/"), "{url}");
    let new_token = url.trim_start_matches("/sub/").to_string();
    assert_ne!(new_token, old_token);
    let r = call(&t.app, "GET", &format!("/sub/{old_token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&t.app, "GET", &format!("/sub/{new_token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);

    // Revoke by subscription id; unknown id -> 404.
    let r = call(&t.app, "POST", &format!("/api/subscriptions/{sub_id}/revoke"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["status"], "revoked");
    let r = call(&t.app, "GET", &format!("/sub/{new_token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&t.app, "GET", "/api/subscriptions", None, c, None).await;
    assert_eq!(r.body["items"][0]["status"], "revoked");
    assert!(r.body["items"][0]["url"].is_null(), "revoked link not revealed");
    let r = call(&t.app, "POST", "/api/subscriptions/99999/rotate", None, c, s).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Backups aliases: create/list/validate/download/delete.
    let r = call(&t.app, "POST", "/api/backups", None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let backup_id = r.body["id"].as_i64().unwrap();
    assert_eq!(r.body["name"], r.body["filename"]);
    let r = call(&t.app, "GET", "/api/backups", None, c, None).await;
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["status"], "ok");
    assert_eq!(items[0]["download_url"], format!("/api/backups/{backup_id}/download"));
    let r = call(&t.app, "POST", &format!("/api/backups/{backup_id}/validate"), None, c, s).await;
    assert_eq!(r.body["valid"], true);
    let r = call(&t.app, "GET", &format!("/api/backups/{backup_id}/download"), None, c, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.len() > 100, "download should return DB bytes");
    let r = call(&t.app, "DELETE", &format!("/api/backups/{backup_id}"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", "/api/backups", None, c, None).await;
    assert!(r.body["items"].as_array().unwrap().is_empty());

    // Server alias shape.
    let r = call(&t.app, "GET", "/api/server", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["hostname"].is_string());
    assert_eq!(r.body["version"], vireon::VERSION);
    assert!(r.body["uptime_seconds"].as_i64().unwrap() > 0);
    assert!(r.body["rx_bytes"].as_u64().is_some());
    assert!(r.body["tx_bytes"].as_u64().is_some());
    assert!(r.body["system"]["memory_total_bytes"].as_u64().unwrap() > 0);
    let services = r.body["services"].as_array().unwrap();
    assert_eq!(services.len(), 6);
    assert_eq!(services[0]["name"], "vless");
    assert_eq!(services[0]["status"], "enabled");

    let r = call(&t.app, "GET", "/api/server/health", None, c, None).await;
    assert_eq!(r.body["status"], "ok");
    assert_eq!(r.body["ok"], true);
    assert_eq!(r.body["checks"][0]["name"], "database");
    assert_eq!(r.body["checks"][0]["ok"], true);

    // Logs: missing file -> empty + note; lines param accepted and capped.
    let r = call(&t.app, "GET", "/api/server/logs?lines=99999", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["logs"].as_array().unwrap().len(), 0);
    assert!(r.body["note"].as_str().unwrap().contains("journal"));
}

#[tokio::test]
async fn server_logs_reads_configured_file_tail() {
    let dir = std::env::temp_dir().join(format!("vireon-log-test-{}", vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let log_path = dir.join("vireon.log");
    std::fs::write(&log_path, "line1\nline2\nline3\nline4\nline5\n").unwrap();
    let t = test_app_with_log(Some(log_path)).await;
    let (cookie, _csrf) = setup_admin(&t.app).await;
    let r = call(&t.app, "GET", "/api/server/logs?lines=2", None, Some(&cookie), None).await;
    assert_eq!(r.body["logs"], json!(["line4", "line5"]));
    let r = call(&t.app, "GET", "/api/server/logs", None, Some(&cookie), None).await;
    assert_eq!(r.body["logs"].as_array().unwrap().len(), 5);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn protocol_settings_persist_and_drive_links() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users", Some(json!({"username": "judy"})), c, s).await;
    let judy = r.body["id"].as_i64().unwrap();

    // Frontend PUT shape: nested settings + flattened copy.
    let r = call(&t.app, "PUT", "/api/protocols/vless",
        Some(json!({"enabled": true,
                    "settings": {"enabled": true, "port": 10444, "transport": "ws",
                                 "security": "tls", "path": "/ws-path", "host": "cdn.example.com"},
                    "port": 10444, "transport": "ws", "security": "tls",
                    "path": "/ws-path", "host": "cdn.example.com"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["id"], "vless");
    assert_eq!(r.body["settings"]["port"], 10444);
    assert_eq!(r.body["settings"]["transport"], "ws");
    assert_eq!(r.body["settings"]["host"], "cdn.example.com");

    // GET reflects persisted settings.
    let r = call(&t.app, "GET", "/api/protocols", None, c, None).await;
    let vless = r.body["items"].as_array().unwrap().iter()
        .find(|p| p["id"] == "vless").unwrap().clone();
    assert_eq!(vless["enabled"], true);
    assert_eq!(vless["status"], "enabled");
    assert_eq!(vless["settings"]["path"], "/ws-path");
    assert_eq!(vless["port"], 10444);

    // Link generation uses stored port/host/transport/path.
    let r = call(&t.app, "GET", &format!("/api/users/{judy}/links"), None, c, None).await;
    let link = r.body["links"]["vless"].as_str().unwrap().to_string();
    assert!(link.contains("@cdn.example.com:10444"), "{link}");
    assert!(link.contains("type=ws"), "{link}");
    assert!(link.contains("path=%2Fws-path"), "{link}");

    // Disabling a protocol globally removes it from links + subscription.
    let r = call(&t.app, "PUT", "/api/protocols/mtproto",
        Some(json!({"enabled": false, "settings": {"enabled": false}})), c, s).await;
    assert_eq!(r.body["status"], "disabled");
    let r = call(&t.app, "GET", &format!("/api/users/{judy}/links"), None, c, None).await;
    assert!(r.body["links"].get("mtproto").is_none(), "{}", r.text);
    assert_eq!(r.body["links"].as_object().unwrap().len(), 5);
    let r = call(&t.app, "GET", "/api/protocols", None, c, None).await;
    let mt = r.body["items"].as_array().unwrap().iter()
        .find(|p| p["id"] == "mtproto").unwrap().clone();
    assert_eq!(mt["enabled"], false);

    // Validation + unknown protocol.
    let r = call(&t.app, "PUT", "/api/protocols/vless",
        Some(json!({"settings": {"port": 70000}})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(&t.app, "PUT", "/api/protocols/nope",
        Some(json!({"enabled": true})), c, s).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dashboard_frontend_shape_and_alerts() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));

    // Fresh panel: no users, no backup -> only the no-backup alert.
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.body["users"]["total"], 0);
    assert_eq!(r.body["traffic_daily"].as_array().unwrap().len(), 14);
    let alerts = r.body["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0]["type"], "no_backup");

    // active + expired + volume-exceeded + disabled users
    call(&t.app, "POST", "/api/users",
        Some(json!({"username": "kate", "volume_bytes": 1000})), c, s).await;
    call(&t.app, "POST", "/api/users",
        Some(json!({"username": "leo", "expires_at": 1000000000})), c, s).await;
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "mia", "volume_bytes": 100})), c, s).await;
    let mia = r.body["id"].as_i64().unwrap();
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "ned", "enabled": false})), c, s).await;
    assert_eq!(r.body["status"], "disabled");

    // Seed real usage + daily traffic directly in the DB.
    let pool = t.state.pool().await;
    sqlx::query("UPDATE users SET upload_bytes=40, download_bytes=80 WHERE id=?")
        .bind(mia).execute(&pool).await.unwrap();
    let today = vireon::dashboard::date_string(vireon::now());
    let yesterday = vireon::dashboard::date_string(vireon::now() - 86400);
    for (day, up, down) in [(&today, 10i64, 20i64), (&yesterday, 1, 2)] {
        sqlx::query("INSERT INTO traffic_daily(user_id,day,upload_bytes,download_bytes) VALUES(?,?,?,?)")
            .bind(mia).bind(day).bind(up).bind(down).execute(&pool).await.unwrap();
    }
    // An old backup row (30 days) -> backup-age alert, not no-backup.
    sqlx::query("INSERT INTO backups(filename,size_bytes,sha256,created_at) VALUES('old.db',1,'x',?)")
        .bind(vireon::now() - 30 * 86400).execute(&pool).await.unwrap();

    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["users"]["total"], 4);
    assert_eq!(r.body["users"]["active"], 1);
    assert_eq!(r.body["users"]["disabled"], 1);
    assert_eq!(r.body["users"]["expired"], 1);
    assert_eq!(r.body["users"]["enabled"], 3); // legacy field kept
    assert_eq!(r.body["traffic"]["used_bytes"], 120);
    assert_eq!(r.body["traffic"]["limit_bytes"], 1100);
    assert_eq!(r.body["traffic"]["remaining_bytes"], 1000); // kate 1000 + mia max(100-120,0)
    assert_eq!(r.body["traffic"]["total_bytes"], 120); // legacy field kept
    assert!(r.body["system"]["cpu_percent"].is_number());
    assert!(r.body["system"]["memory_total_bytes"].as_u64().unwrap() > 0);
    assert!(r.body["system"]["disk_total_bytes"].as_u64().unwrap() > 0);
    assert_eq!(r.body["services"].as_array().unwrap().len(), 6);
    assert_eq!(r.body["protocols"].as_array().unwrap().len(), 6);
    assert_eq!(r.body["services"][0]["name"], "vless");
    assert_eq!(r.body["services"][0]["enabled"], true);

    let daily = r.body["traffic_daily"].as_array().unwrap();
    assert_eq!(daily.len(), 14);
    assert_eq!(daily[13]["date"], today);
    assert_eq!(daily[13]["bytes"], 30);
    assert_eq!(daily[12]["date"], yesterday);
    assert_eq!(daily[12]["bytes"], 3);
    assert_eq!(daily[0]["bytes"], 0);

    let alerts = r.body["alerts"].as_array().unwrap();
    let types: Vec<&str> = alerts.iter().filter_map(|a| a["type"].as_str()).collect();
    assert!(types.contains(&"expired_users"), "{types:?}");
    assert!(types.contains(&"volume_exceeded"), "{types:?}");
    assert!(types.contains(&"backup_old"), "{types:?}");
    for a in alerts { assert!(a["message"].as_str().unwrap().len() > 3); }

    let events = r.body["recent_events"].as_array().unwrap();
    assert!(!events.is_empty());
    assert!(events[0]["type"].is_string());
    assert!(events[0]["message"].is_string());
}

#[tokio::test]
async fn settings_frontend_fields() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));

    let r = call(&t.app, "GET", "/api/settings", None, c, None).await;
    assert_eq!(r.body["panel_port"], 8080);
    assert_eq!(r.body["language"], "fa");
    assert_eq!(r.body["telegram_token_configured"], false);
    assert_eq!(r.body["server_host"], r.body["host"]);
    assert_eq!(r.body["vless_port"], 443);

    // Exact frontend settings-page payload shape.
    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"server_host": "vpn2.example.com", "host": "vpn2.example.com",
                    "language": "en", "telegram_chat_id": "4242",
                    "panel_port": 18080, "vless_port": 10443, "mtproto_port": 18446,
                    "telegram_bot_token": "123456:SECRETTOKEN"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["host"], "vpn2.example.com");
    assert_eq!(r.body["server_host"], "vpn2.example.com");
    assert_eq!(r.body["panel_port"], 18080);
    assert_eq!(r.body["language"], "en");
    assert_eq!(r.body["vless_port"], 10443);
    assert_eq!(r.body["ports"]["vless"], 10443);
    assert_eq!(r.body["mtproto_port"], 18446);
    assert_eq!(r.body["telegram_token_configured"], true);
    assert!(!r.text.contains("SECRETTOKEN"), "token leaked: {}", r.text);

    let r = call(&t.app, "GET", "/api/settings", None, c, None).await;
    assert_eq!(r.body["panel_port"], 18080);
    assert_eq!(r.body["language"], "en");
    assert!(!r.text.contains("SECRETTOKEN"));

    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"panel_port": 0})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn user_create_frontend_aliases() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));

    // name + duration_days + volume_bytes + protocols[] (frontend payload)
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"name": "gina", "username": "gina", "note": "", "enabled": true,
                    "protocols": ["vless", "trojan"], "volume_bytes": 12345,
                    "expires_at": null, "duration_days": 30})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let gina = r.body["id"].as_i64().unwrap();
    assert_eq!(r.body["username"], "gina");
    assert_eq!(r.body["name"], "gina");
    assert_eq!(r.body["volume_limit_bytes"], 12345);
    assert_eq!(r.body["volume_bytes"], 12345);
    let span = r.body["expires_at"].as_i64().unwrap() - r.body["created_at"].as_i64().unwrap();
    assert!((30 * 86400 - 2..=30 * 86400 + 2).contains(&span), "span {span}");
    assert_eq!(r.body["protocols"], json!(["vless", "trojan"]));

    // Only the listed protocols produce links.
    let r = call(&t.app, "GET", &format!("/api/users/{gina}/links"), None, c, None).await;
    let links = r.body["links"].as_object().unwrap();
    assert_eq!(links.len(), 2, "{links:?}");
    assert!(links.contains_key("vless") && links.contains_key("trojan"));

    // Detail: configs + activity in frontend shape.
    let r = call(&t.app, "GET", &format!("/api/users/{gina}"), None, c, None).await;
    let configs = r.body["configs"].as_array().unwrap();
    assert_eq!(configs.len(), 6);
    let vless_cfg = configs.iter().find(|x| x["protocol"] == "vless").unwrap();
    assert!(vless_cfg["config"].as_str().unwrap().starts_with("vless://"));
    assert_eq!(vless_cfg["status"], "enabled");
    let wg_cfg = configs.iter().find(|x| x["protocol"] == "wireguard").unwrap();
    assert_eq!(wg_cfg["status"], "disabled");
    assert!(!r.body["activity"].as_array().unwrap().is_empty());

    // ISO-8601 expires_at; explicit expires_at wins over duration_days.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "hank", "expires_at": "2030-01-02T00:00:00Z",
                    "duration_days": 1})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["expires_at"], 1893542400i64);
    let hank = r.body["id"].as_i64().unwrap();

    // Update with protocols[] + explicit null expiry (clears).
    let r = call(&t.app, "PUT", &format!("/api/users/{hank}"),
        Some(json!({"name": "hank", "username": "hank", "note": "", "enabled": true,
                    "protocols": ["shadowsocks"], "volume_bytes": 0,
                    "expires_at": null})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["expires_at"].is_null());
    assert_eq!(r.body["protocols"], json!(["shadowsocks"]));

    // Unknown protocol in create -> 400, no user created.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "ivan2", "protocols": ["nope"]})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // List: page/per_page + status filter + protocols column.
    let r = call(&t.app, "GET", "/api/users?page=1&per_page=1", None, c, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(r.body["total"], 2);
    assert_eq!(r.body["per_page"], 1);
    let r = call(&t.app, "GET", "/api/users?status=active", None, c, None).await;
    assert_eq!(r.body["total"], 2);
    assert!(r.body["items"][0]["protocols"].is_array());
    let r = call(&t.app, "GET", "/api/users?status=expired", None, c, None).await;
    assert_eq!(r.body["total"], 0);

    // add-volume with volume_bytes; bulk extend/add_volume/reset_usage.
    let r = call(&t.app, "POST", &format!("/api/users/{gina}/add-volume"),
        Some(json!({"volume_bytes": 655})), c, s).await;
    assert_eq!(r.body["volume_limit_bytes"], 13000);
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"ids": [gina, hank], "action": "extend", "days": 5})), c, s).await;
    assert_eq!(r.body["affected"], 2);
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"ids": [gina], "action": "add_volume", "volume_bytes": 1000})), c, s).await;
    assert_eq!(r.body["affected"], 1);
    let r = call(&t.app, "GET", &format!("/api/users/{gina}"), None, c, None).await;
    assert_eq!(r.body["volume_limit_bytes"], 14000);
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"ids": [gina], "action": "reset_usage"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"ids": [gina], "action": "bogus"})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cli_backup_restore_and_create_admin() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    call(&t.app, "POST", "/api/users", Some(json!({"username": "olga"})), c, s).await;

    // create-admin core: admin already exists -> "exists", password untouched.
    let pool = t.state.pool().await;
    let outcome = vireon::auth::create_admin_cli(&pool, "admin", Some("other-password"))
        .await.unwrap();
    assert_eq!(outcome, "exists");
    let r = call(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "other-password"})), None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})), None, None).await;
    assert_eq!(r.status, StatusCode::OK);

    // CLI backup bundle into the backup dir (history row recorded).
    let config_path = t.dir.join("config.toml");
    std::fs::write(&config_path, "[panel]\nport = 8080\n").unwrap();
    let cfg = vireon::config::Config {
        db_path: t.dir.join("test.db"),
        backup_dir: t.dir.join("backups"),
        config_path: Some(config_path),
        ..Default::default()
    };
    let bundle = t.dir.join("backups").join("vireon-backup-test.tar.gz");
    let out = vireon::backup::cli_backup(&cfg, &bundle).await.unwrap();
    assert_eq!(out, bundle);
    let bytes = std::fs::read(&bundle).unwrap();
    assert_eq!(&bytes[..2], &[0x1f, 0x8b], "bundle must be gzip");
    // Bundle validates and contains db + config.
    let manifest = vireon::backup::validate_backup_file(&bundle).await.unwrap();
    assert_eq!(manifest["includes_config"], true);
    let (db_bytes, _) = vireon::backup::extract_db(&bundle).unwrap();
    assert!(db_bytes.len() > 1000);
    let r = call(&t.app, "GET", "/api/backups", None, c, None).await;
    let names: Vec<&str> = r.body["items"].as_array().unwrap().iter()
        .filter_map(|b| b["name"].as_str()).collect();
    assert!(names.contains(&"vireon-backup-test.tar.gz"), "{names:?}");

    // Restore the bundle onto a fresh DB path; data + admin come back.
    let restored_dir = t.dir.join("restored");
    std::fs::create_dir_all(&restored_dir).unwrap();
    let cfg2 = vireon::config::Config {
        db_path: restored_dir.join("vireon.db"),
        backup_dir: restored_dir.join("backups"),
        ..Default::default()
    };
    vireon::backup::cli_restore(&cfg2, &bundle).await.unwrap();
    let state2 = vireon::make_state(cfg2.db_path.clone(), cfg2.backup_dir.clone()).await.unwrap();
    let app2 = vireon::build_app(state2);
    let r = call(&app2, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})), None, None).await;
    assert_eq!(r.status, StatusCode::OK, "login on restored DB: {}", r.text);
    let cookie2 = session_cookie(&r);
    let r = call(&app2, "GET", "/api/users?search=olga", None, Some(&cookie2), None).await;
    assert_eq!(r.body["total"], 1);

    // Raw .db restore input also works (API backup format).
    let cfg3 = vireon::config::Config {
        db_path: restored_dir.join("raw.db"),
        backup_dir: restored_dir.join("backups"),
        ..Default::default()
    };
    let raw = t.dir.join("raw-copy.db");
    std::fs::write(&raw, &db_bytes).unwrap();
    vireon::backup::cli_restore(&cfg3, &raw).await.unwrap();
    assert!(cfg3.db_path.exists());

    // create-admin on a fresh DB: created once, then exists.
    let fresh = vireon::connect_db(&t.dir.join("fresh.db")).await.unwrap();
    assert_eq!(vireon::auth::create_admin_cli(&fresh, "root", Some("password123"))
        .await.unwrap(), "created");
    assert_eq!(vireon::auth::create_admin_cli(&fresh, "root", Some("changed-password"))
        .await.unwrap(), "exists");
    // Missing password on a fresh DB is an error, not a silent default.
    let fresh2 = vireon::connect_db(&t.dir.join("fresh2.db")).await.unwrap();
    assert!(vireon::auth::create_admin_cli(&fresh2, "root", None).await.is_err());
}

// ---------- fundamental-fix mission: sub page, geo, hy2, health ----------

#[tokio::test]
async fn subscription_page_negotiation_and_geo_naming() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "sara", "days": 30, "volume_gb": 10})), c, s).await;
    let token = r.body["subscription_token"].as_str().unwrap().to_string();

    // Browser Accept -> Premium Dark HTML page with real DB data.
    let r = call_accept(&t.app, &format!("/sub/{token}"),
        "text/html,application/xhtml+xml").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("content-type").unwrap().to_str().unwrap().contains("text/html"));
    for needle in ["sara", "فعال", "10.00 GB", "کانفیگ فعال", "کانفیگ‌ها",
                   "🌐 Unknown", "dir=\"rtl\""] {
        assert!(r.text.contains(needle), "sub page missing {needle}");
    }
    // Per-config cards: own configs copyable one by one (like
    // Arshia-Panel), each with copy button + QR, plus copy-all.
    for needle in ["vless://", "vmess://", "trojan://", "ss://",
                   "wireguard://", "کپی کانفیگ", "کپی همه کانفیگ‌ها",
                   "کپی لینک اشتراک", "data-copy-target=\"cfg-0\"",
                   "id=\"all-links\"", "<svg", "🌐 Unknown | VLESS"] {
        assert!(r.text.contains(needle), "sub page missing {needle}");
    }
    // One copy button per active config (6 protocols + SS-WS fallback).
    assert_eq!(r.text.matches("data-copy-target=").count(), 7);
    assert_eq!(r.text.matches("class=\"cfg\"").count(), 7);
    assert!(r.text.contains("plugin=") && r.text.contains("Shadowsocks%20WS"), "SS-WS fallback missing");

    // Client Accept -> base64 (unchanged), names carry flag+country.
    let r = call_accept(&t.app, &format!("/sub/{token}"), "*/*").await;
    assert_eq!(r.status, StatusCode::OK);
    let decoded = String::from_utf8(B64.decode(r.text.trim()).unwrap()).unwrap();
    assert!(decoded.contains("vless://"), "{decoded}");
    // Unknown geo until detected: 🌐 Unknown | VLESS, percent-encoded.
    assert!(decoded.contains("%F0%9F%8C%90%20Unknown%20%7C%20VLESS"), "{decoded}");
    assert!(!decoded.contains("hysteria2://"), "{decoded}");
    // WG link must carry allowedips or clients import a routeless peer.
    let wg = decoded.lines().find(|l| l.starts_with("wireguard://")).unwrap();
    assert!(wg.contains("allowedips=0.0.0.0%2F0%2C%3A%3A%2F0"), "{wg}");
    assert!(wg.contains("publickey=") && wg.contains("address="), "{wg}");
    assert!(wg.contains("mtu=1280"), "{wg}");

    // Standard WireGuard .conf download from the sub page/token.
    let r = call_accept(&t.app, &format!("/sub/{token}"), "text/html").await;
    assert!(r.text.contains(&format!("/sub/{token}/wireguard.conf")), "wg download link");
    assert!(r.text.contains("دانلود فایل WireGuard"), "wg download label");
    let r = call(&t.app, "GET", &format!("/sub/{token}/wireguard.conf"), None, None, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.headers.get("content-disposition").unwrap().to_str().unwrap()
        .contains("vireon-sara.conf"));
    for needle in ["[Interface]", "PrivateKey = ", "Address = 10.66.0.",
                   "DNS = 1.1.1.1", "MTU = 1280", "[Peer]", "PublicKey = ",
                   "Endpoint = ", "AllowedIPs = 0.0.0.0/0, ::/0",
                   "PersistentKeepalive = 25"] {
        assert!(r.text.contains(needle), "wg conf missing {needle}: {}", r.text);
    }
    // Bad token gets nothing.
    let r = call(&t.app, "GET", "/sub/00000000000000000000000000000000/wireguard.conf",
        None, None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // ?format overrides negotiation both ways.
    let r = call_accept(&t.app, &format!("/sub/{token}?format=raw"), "text/html").await;
    assert!(B64.decode(r.text.trim()).is_ok(), "format=raw must stay base64");
    let r = call_accept(&t.app, &format!("/sub/{token}?format=html"), "*/*").await;
    assert!(r.text.contains("<!DOCTYPE html>"));

    // Manual geo override via settings -> flag/country in names + page.
    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"geo_country_code": "CZ", "geo_country_name": "Czechia",
                    "geo_city": "Prague"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["geo"]["flag"], "🇨🇿");
    assert_eq!(r.body["geo"]["country_name"], "Czechia");
    assert_eq!(r.body["geo"]["manual"], true);
    let r = call_accept(&t.app, &format!("/sub/{token}"), "*/*").await;
    let decoded = String::from_utf8(B64.decode(r.text.trim()).unwrap()).unwrap();
    assert!(decoded.contains("Czechia%20%7C%20VLESS"), "{decoded}");
    assert!(decoded.contains("Czechia%20%7C%20Shadowsocks"), "{decoded}");
    // VMess ps field carries the same name (inside base64 JSON).
    let vmess = decoded.lines().find(|l| l.starts_with("vmess://")).unwrap();
    let vmess_json: Value = serde_json::from_slice(
        &B64.decode(vmess.trim_start_matches("vmess://")).unwrap()).unwrap();
    assert_eq!(vmess_json["ps"], "🇨🇿 Czechia | VMess");
    let r = call_accept(&t.app, &format!("/sub/{token}"), "text/html").await;
    assert!(r.text.contains("🇨🇿 Czechia — Prague"), "page location");
    assert!(r.text.contains("🇨🇿 Czechia | VLESS"), "page server list");

    // Detect must not overwrite a manual override (no network call made).
    let r = call(&t.app, "POST", "/api/server/geo/detect", Some(json!({})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["skipped"], "manual_override");
    assert_eq!(r.body["geo"]["country_code"], "CZ");

    // Invalid manual code rejected; clearing returns to Unknown.
    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"geo_country_code": "CZE", "geo_country_name": "Czechia"})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"geo_manual": false})), c, s).await;
    assert_eq!(r.body["geo"]["status"], "unknown");
    assert_eq!(r.body["geo"]["flag"], "🌐");

    // Public info carries geo + counts.
    let r = call(&t.app, "GET", &format!("/api/sub/{token}/info"), None, None, None).await;
    assert_eq!(r.body["active_configs"], 7);
    assert_eq!(r.body["geo"]["status"], "unknown");
    assert!(r.body["days_left"].as_i64().unwrap() >= 29);
}

#[tokio::test]
async fn health_check_shape_and_auth() {
    let t = test_app().await;
    let r = call(&t.app, "GET", "/api/server/health-check", None, None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    // Point protocols at a closed localhost port: probes fail fast with a
    // reason, independently, without listening on anything.
    call(&t.app, "PUT", "/api/settings",
        Some(json!({"host": "127.0.0.1"})), c, s).await;
    call(&t.app, "PUT", "/api/protocols/mtproto",
        Some(json!({"enabled": false})), c, s).await;
    let r = call(&t.app, "GET", "/api/server/health-check", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["test_type"], "tcp_connect");
    assert_eq!(r.body["timeout_seconds"], 3);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 6);
    for item in items {
        // UDP protocols must not be TCP-probed (false offline).
        if matches!(item["protocol"].as_str(), Some("wireguard")) {
            assert_eq!(item["test_type"], "udp_icmp", "{item}");
            assert!(item["status"] == "unknown" || item["status"] == "offline", "{item}");
        } else {
            assert_eq!(item["test_type"], "tcp_connect", "{item}");
        }
        assert!(item["last_checked"].as_i64().unwrap() > 0);
        assert!(item["host"].is_string() && item["port"].as_i64().unwrap() > 0);
        if item["protocol"] == "mtproto" {
            assert_eq!(item["status"], "disabled");
        } else if item["test_type"] == "tcp_connect" {
            assert_eq!(item["online"], false, "{item}");
            assert!(item["error"].as_str().unwrap().len() > 3, "{item}");
            assert!(item["latency_ms"].is_null());
        }
    }
    // Diagnostics: persisted last result + warnings, no credentials.
    let r = call(&t.app, "GET", "/api/protocols/diagnostics", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ditems = r.body["items"].as_array().unwrap();
    assert_eq!(ditems.len(), 6);
    let hy2 = ditems.iter().find(|i| i["protocol"] == "wireguard").unwrap();
    assert!(hy2["last_checked"].as_i64().unwrap() > 0);
    assert_eq!(hy2["test_type"], "udp_icmp");
    assert!(hy2["warnings"].is_array());
    // Invalid transport/security are rejected, not silently stored.
    let r = call(&t.app, "PUT", "/api/protocols/vless",
        Some(json!({"settings": {"transport": "banana"}})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    // Geo detect without a real host is a clear error, never a guess.
    call(&t.app, "PUT", "/api/settings",
        Some(json!({"host": "example.com"})), c, s).await;
    let r = call(&t.app, "POST", "/api/server/geo/detect", Some(json!({})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn inbounds_crud_config_and_sub_links() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "ibuser", "days": 30})), c, s).await;
    let token = r.body["subscription_token"].as_str().unwrap().to_string();
    // Seeded defaults incl. SS enabled
    let r = call(&t.app, "GET", "/api/inbounds", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 5, "{items:?}");
    assert!(items.iter().any(|i| i["tag"] == "shadowsocks-ws"
        && i["transport"] == "ws" && i["path"] == "/vireon-ss"));
    assert!(items.iter().any(|i| i["protocol"] == "shadowsocks" && i["enabled"] == true));
    // Create xhttp + reality inbounds
    let r = call(&t.app, "POST", "/api/inbounds",
        Some(json!({"tag": "vless-xhttp", "protocol": "vless", "transport": "xhttp",
            "security": "tls", "port": 18443, "path": "/xh", "host": "cdn.example.com",
            "sni": "cdn.example.com"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let xid = r.body["id"].as_i64().unwrap();
    let r = call(&t.app, "POST", "/api/inbounds",
        Some(json!({"tag": "vless-reality", "protocol": "vless", "transport": "tcp",
            "security": "reality", "port": 18444, "sni": "www.example.com",
            "extra": {"reality_public_key": "PUB", "reality_private_key": "PRIV",
                      "reality_short_id": "ab"}})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["extra"]["reality_private_key"], "***");
    // Invalid combos rejected
    let r = call(&t.app, "POST", "/api/inbounds",
        Some(json!({"protocol": "hysteria2"})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Sub carries xhttp + reality + ss, no hysteria2
    let r = call_accept(&t.app, &format!("/sub/{token}"), "*/*").await;
    let decoded = String::from_utf8(B64.decode(r.text.trim()).unwrap()).unwrap();
    assert!(decoded.contains("type=xhttp"), "{decoded}");
    assert!(decoded.contains("security=reality") && decoded.contains("pbk=PUB"), "{decoded}");
    assert!(decoded.contains("ss://"), "{decoded}");
    assert!(!decoded.contains("hysteria2"), "{decoded}");
    // Core configs
    let r = call(&t.app, "GET", "/api/inbounds/config?engine=xray", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("xhttpSettings") && r.text.contains("realitySettings"), "{}", r.text);
    let r = call(&t.app, "GET", "/api/inbounds/config?engine=singbox", None, c, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST); // xhttp needs xray
    // Disable + delete
    let r = call(&t.app, "PUT", &format!("/api/inbounds/{xid}"),
        Some(json!({"enabled": false})), c, s).await;
    assert_eq!(r.body["enabled"], false);
    let r = call(&t.app, "GET", "/api/inbounds/config?engine=singbox", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = call(&t.app, "DELETE", &format!("/api/inbounds/{xid}"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK);
}


#[tokio::test]
async fn ports_endpoint_conflict_and_user_inbound_selection() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    // Ports endpoint: honest sources, used ports not offered.
    let r = call(&t.app, "GET", "/api/inbounds/ports", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["available"].is_array() && r.body["listening"].is_array());
    let used: Vec<i64> = r.body["used_by_inbounds"].as_array().unwrap()
        .iter().map(|u| u["port"].as_i64().unwrap()).collect();
    assert!(used.contains(&443), "{used:?}");
    for a in r.body["available"].as_array().unwrap() {
        assert!(!used.contains(&a["port"].as_i64().unwrap()));
        assert!(["allocated", "free"].contains(&a["source"].as_str().unwrap()));
    }
    // Port conflict with an enabled inbound is rejected; custom free
    // port is accepted (manual entry always allowed).
    let r = call(&t.app, "POST", "/api/inbounds",
        Some(json!({"tag": "dup", "protocol": "vless", "transport": "tcp",
            "security": "tls", "port": 443})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = call(&t.app, "POST", "/api/inbounds",
        Some(json!({"tag": "custom-port", "protocol": "trojan",
            "transport": "tcp", "security": "tls", "port": 19090})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let custom_id = r.body["id"].as_i64().unwrap();
    // User restricted to the custom inbound only.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "onlycustom", "days": 30,
            "inbound_ids": [custom_id]})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["inbound_ids"], json!([custom_id]));
    let token = r.body["subscription_token"].as_str().unwrap().to_string();
    let r = call_accept(&t.app, &format!("/sub/{token}"), "*/*").await;
    let decoded = String::from_utf8(B64.decode(r.text.trim()).unwrap()).unwrap();
    assert!(decoded.contains("trojan://") && decoded.contains(":19090"), "{decoded}");
    assert!(!decoded.contains("vless://") && !decoded.contains("vmess://")
        && !decoded.contains("ss://"), "{decoded}");
    // Core config: user only inside the custom inbound.
    let r = call(&t.app, "GET", "/api/inbounds/config?engine=singbox", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    for ib in r.body["config"]["inbounds"].as_array().unwrap() {
        let names: Vec<&str> = ib["users"].as_array().map(|us| us.iter()
            .filter_map(|u| u["name"].as_str()).collect()).unwrap_or_default();
        if ib["tag"] == "custom-port" {
            assert!(names.contains(&"onlycustom"), "{ib}");
        } else {
            assert!(!names.contains(&"onlycustom"), "{ib}");
        }
    }
    // Unknown inbound id rejected; clearing selection = all again.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "badib", "inbound_ids": [99999]})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(&t.app, "GET", "/api/users?search=onlycustom", None, c, None).await;
    let uid = r.body["items"][0]["id"].as_i64().unwrap();
    assert_eq!(r.body["items"][0]["inbound_ids"], json!([custom_id]));
    let r = call(&t.app, "PUT", &format!("/api/users/{uid}"),
        Some(json!({"inbound_ids": []})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["inbound_ids"].is_null(), "{}", r.text);
    let r = call_accept(&t.app, &format!("/sub/{token}"), "*/*").await;
    let decoded = String::from_utf8(B64.decode(r.text.trim()).unwrap()).unwrap();
    assert!(decoded.contains("vless://") && decoded.contains("ss://"), "{decoded}");
}

// ---------- Stage 1+2: RBAC, operators, quota, lifecycle ----------

async fn login_as(app: &Router, username: &str, password: &str) -> (String, String) {
    let r = call(app, "POST", "/api/auth/login",
        Some(json!({"username": username, "password": password})), None, None).await;
    assert_eq!(r.status, StatusCode::OK, "login {username}: {}", r.text);
    (session_cookie(&r), r.body["csrf_token"].as_str().unwrap().to_string())
}

async fn make_operator(app: &Router, c: Option<&str>, s: Option<&str>, body: Value) -> Value {
    let r = call(app, "POST", "/api/operators", Some(body), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "create operator: {}", r.text);
    r.body
}

#[tokio::test]
async fn rbac_operator_isolation_and_viewer_readonly() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    // Setup admin is owner.
    let r = call(&t.app, "GET", "/api/auth/me", None, c, None).await;
    assert_eq!(r.body["admin"]["role"], "owner");

    make_operator(&t.app, c, s, json!({"username": "op1", "password": "password123", "role": "operator"})).await;
    make_operator(&t.app, c, s, json!({"username": "op2", "password": "password123", "role": "operator"})).await;
    make_operator(&t.app, c, s, json!({"username": "look", "password": "password123", "role": "viewer"})).await;
    make_operator(&t.app, c, s, json!({"username": "boss2", "password": "password123", "role": "admin"})).await;

    let (c1, s1) = login_as(&t.app, "op1", "password123").await;
    let (c2, s2) = login_as(&t.app, "op2", "password123").await;
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "alice", "volume_limit_bytes": 1000})), Some(&c1), Some(&s1)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let alice = r.body["id"].as_i64().unwrap();
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "bob", "volume_limit_bytes": 1000})), Some(&c2), Some(&s2)).await;
    let bob = r.body["id"].as_i64().unwrap();

    // List isolation + dashboard counts scoped.
    let r = call(&t.app, "GET", "/api/users", None, Some(&c1), None).await;
    assert_eq!(r.body["total"], 1);
    assert_eq!(r.body["items"][0]["username"], "alice");
    let r = call(&t.app, "GET", "/api/dashboard", None, Some(&c1), None).await;
    assert_eq!(r.body["users"]["total"], 1);
    assert_eq!(r.body["role"], "operator");
    // Cross-operator detail/update/delete/links/subscription denied.
    for (m, uri, body) in [
        ("GET", format!("/api/users/{bob}"), None),
        ("PUT", format!("/api/users/{bob}"), Some(json!({"note": "x"}))),
        ("DELETE", format!("/api/users/{bob}"), None),
        ("GET", format!("/api/users/{bob}/links"), None),
        ("GET", format!("/api/users/{bob}/subscription"), None),
        ("POST", format!("/api/users/{bob}/subscription/rotate"), None),
        ("POST", format!("/api/users/{bob}/disable"), None),
        ("GET", format!("/api/users/{bob}/events"), None),
    ] {
        let r = call(&t.app, m, &uri, body, Some(&c1), Some(&s1)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{m} {uri}: {}", r.text);
    }
    // Bulk touching another operator's user changes nothing.
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"action": "disable", "ids": [alice, bob]})), Some(&c1), Some(&s1)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, Some(&c1), None).await;
    assert_eq!(r.body["status"], "active", "bulk must be all-or-nothing");
    // Subscriptions list scoped; operator barred from sensitive areas.
    let r = call(&t.app, "GET", "/api/subscriptions", None, Some(&c1), None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(r.body["items"][0]["user_name"], "alice");
    for uri in ["/api/settings", "/api/backup", "/api/audit", "/api/protocols",
                "/api/inbounds", "/api/server", "/api/operators", "/api/telegram/status"] {
        let r = call(&t.app, "GET", uri, None, Some(&c1), None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "operator {uri}");
    }

    // Viewer: read-only, no credentials/settings/backup/audit/operators.
    let (cv, sv) = login_as(&t.app, "look", "password123").await;
    let r = call(&t.app, "GET", "/api/users", None, Some(&cv), None).await;
    assert_eq!(r.body["total"], 2);
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, Some(&cv), None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["configs"].as_array().unwrap().len(), 0, "viewer must not get configs");
    for (m, uri, body) in [
        ("POST", "/api/users".to_string(), Some(json!({"username": "mallory"}))),
        ("PUT", format!("/api/users/{alice}"), Some(json!({"note": "x"}))),
        ("DELETE", format!("/api/users/{alice}"), None),
        ("POST", format!("/api/users/{alice}/extend"), Some(json!({"days": 5}))),
        ("POST", "/api/users/bulk".to_string(), Some(json!({"action": "disable", "ids": [alice]}))),
        ("POST", "/api/users/maintenance".to_string(), None),
        ("GET", format!("/api/users/{alice}/links"), None),
        ("GET", format!("/api/users/{alice}/subscription"), None),
        ("GET", "/api/subscriptions".to_string(), None),
        ("GET", "/api/settings".to_string(), None),
        ("GET", "/api/backup".to_string(), None),
        ("GET", "/api/audit".to_string(), None),
        ("GET", "/api/operators".to_string(), None),
        ("GET", "/api/protocols".to_string(), None),
    ] {
        let r = call(&t.app, m, &uri, body, Some(&cv), Some(&sv)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "viewer {m} {uri}: {}", r.text);
    }

    // Admin: full except operator management.
    let (ca, sa) = login_as(&t.app, "boss2", "password123").await;
    let r = call(&t.app, "GET", "/api/users", None, Some(&ca), None).await;
    assert_eq!(r.body["total"], 2);
    let r = call(&t.app, "GET", "/api/settings", None, Some(&ca), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", "/api/operators", None, Some(&ca), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "POST", "/api/operators",
        Some(json!({"username": "sneaky", "password": "password123", "role": "operator"})),
        Some(&ca), Some(&sa)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn operator_quota_credit_and_management() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let op = make_operator(&t.app, c, s, json!({
        "username": "opr", "password": "password123", "role": "operator",
        "quota_volume_bytes": 1000, "quota_users": 2})).await;
    let op_id = op["id"].as_i64().unwrap();
    assert_eq!(op["allocated_volume_bytes"], 0);
    assert_eq!(op["remaining_volume_bytes"], 1000);

    let (co, so) = login_as(&t.app, "opr", "password123").await;
    let (co, so) = (Some(co.as_str()), Some(so.as_str()));
    // Unlimited user under finite quota refused.
    let r = call(&t.app, "POST", "/api/users", Some(json!({"username": "u0"})), co, so).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "u1", "volume_limit_bytes": 600})), co, so).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let u1 = r.body["id"].as_i64().unwrap();
    // 600 + 500 > 1000 quota.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "u2", "volume_limit_bytes": 500})), co, so).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "u2", "volume_limit_bytes": 400})), co, so).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let u2 = r.body["id"].as_i64().unwrap();
    // User-count quota (2) now full.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "u3", "volume_limit_bytes": 1})), co, so).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Update volume beyond quota refused; add-volume beyond refused.
    let r = call(&t.app, "PUT", &format!("/api/users/{u1}"),
        Some(json!({"volume_limit_bytes": 700})), co, so).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "POST", &format!("/api/users/{u1}/add-volume"),
        Some(json!({"volume_bytes": 1})), co, so).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Bulk add-volume beyond quota refused as a whole.
    let r = call(&t.app, "POST", "/api/users/bulk",
        Some(json!({"action": "add_volume", "ids": [u1, u2], "volume_bytes": 10})), co, so).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Report: allocated/used/count.
    let r = call(&t.app, "GET", &format!("/api/operators/{op_id}"), None, c, None).await;
    assert_eq!(r.body["allocated_volume_bytes"], 1000);
    assert_eq!(r.body["user_count"], 2);
    assert_eq!(r.body["remaining_volume_bytes"], 0);
    // Deleting a user refunds allocation; then create fits again.
    let r = call(&t.app, "DELETE", &format!("/api/users/{u2}"), None, co, so).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", &format!("/api/operators/{op_id}"), None, c, None).await;
    assert_eq!(r.body["allocated_volume_bytes"], 600);
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "u3", "volume_limit_bytes": 400})), co, so).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Operator with users cannot be deleted.
    let r = call(&t.app, "DELETE", &format!("/api/operators/{op_id}"), None, c, s).await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Credit expiry blocks create/extend/add-volume.
    let past = vireon::now() - 3600;
    let op2 = make_operator(&t.app, c, s, json!({
        "username": "broke", "password": "password123", "role": "operator",
        "credit_expires_at": past})).await;
    let op2_id = op2["id"].as_i64().unwrap();
    let (cb, sb) = login_as(&t.app, "broke", "password123").await;
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "x1", "volume_limit_bytes": 10})), Some(&cb), Some(&sb)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "credit-expired create: {}", r.text);
    // Owner creates a user owned by the credit-expired operator.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "x1", "volume_limit_bytes": 10, "owner_admin_id": op2_id})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let x1 = r.body["id"].as_i64().unwrap();
    assert_eq!(r.body["owner_admin_id"], op2_id);
    let r = call(&t.app, "POST", &format!("/api/users/{x1}/extend"),
        Some(json!({"days": 5})), Some(&cb), Some(&sb)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "credit-expired extend");
    let r = call(&t.app, "POST", &format!("/api/users/{x1}/add-volume"),
        Some(json!({"volume_bytes": 10})), Some(&cb), Some(&sb)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "credit-expired add-volume");

    // Reset password forces re-login; disable blocks login + session.
    let r = call(&t.app, "POST", &format!("/api/operators/{op2_id}/reset-password"),
        Some(json!({"password": "newpassword1"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", "/api/auth/me", None, Some(&cb), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "old session killed on reset");
    let (cb2, _sb2) = login_as(&t.app, "broke", "newpassword1").await;
    let r = call(&t.app, "POST", &format!("/api/operators/{op2_id}/disable"), None, c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["enabled"], false);
    let r = call(&t.app, "GET", "/api/auth/me", None, Some(&cb2), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "session killed on disable");
    let r = call(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "broke", "password": "newpassword1"})), None, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "disabled account cannot log in");
}

#[tokio::test]
async fn user_lifecycle_events_csv_maintenance() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let future = vireon::now() + 7 * 86400;
    let r = call(&t.app, "POST", "/api/users", Some(json!({
        "username": "later", "volume_limit_bytes": 1000, "start_at": future,
        "device_limit": 3, "expiry_message": "تمدید کنید"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["status"], "not_started");
    assert_eq!(r.body["device_limit"], 3);
    assert_eq!(r.body["expiry_message"], "تمدید کنید");
    let later = r.body["id"].as_i64().unwrap();
    let token = r.body["subscription_token"].as_str().unwrap().to_string();
    // Not-started subscription serves no configs.
    let r = call(&t.app, "GET", &format!("/sub/{token}"), None, None, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "GET", &format!("/api/sub/{token}/info"), None, None, None).await;
    assert_eq!(r.body["status"], "not_started");
    assert_eq!(r.body["device_limit"], 3);
    // Status filter.
    let r = call(&t.app, "GET", "/api/users?status=not_started", None, c, None).await;
    assert_eq!(r.body["total"], 1);
    let r = call(&t.app, "GET", "/api/users?status=active", None, c, None).await;
    assert_eq!(r.body["total"], 0);

    // Start now -> active; lifecycle ops logged as events.
    let r = call(&t.app, "PUT", &format!("/api/users/{later}"),
        Some(json!({"start_at": vireon::now() - 60, "device_limit": 2})), c, s).await;
    assert_eq!(r.body["status"], "active");
    assert_eq!(r.body["device_limit"], 2);
    call(&t.app, "POST", &format!("/api/users/{later}/extend"), Some(json!({"days": 10})), c, s).await;
    call(&t.app, "POST", &format!("/api/users/{later}/add-volume"), Some(json!({"volume_bytes": 500})), c, s).await;
    call(&t.app, "POST", &format!("/api/users/{later}/reset-usage"), None, c, s).await;
    call(&t.app, "POST", &format!("/api/users/{later}/disable"), None, c, s).await;
    call(&t.app, "POST", &format!("/api/users/{later}/enable"), None, c, s).await;
    let r = call(&t.app, "GET", &format!("/api/users/{later}"), None, c, None).await;
    let actions: Vec<&str> = r.body["events"].as_array().unwrap()
        .iter().map(|e| e["action"].as_str().unwrap()).collect();
    for want in ["create", "update", "extend", "add_volume", "reset_usage", "disable", "enable"] {
        assert!(actions.contains(&want), "missing event {want}: {actions:?}");
    }
    assert_eq!(r.body["events"][0]["actor"], "admin");

    // CSV export (owner: all; operator: own only).
    make_operator(&t.app, c, s, json!({"username": "opx", "password": "password123", "role": "operator"})).await;
    let (cox, sox) = login_as(&t.app, "opx", "password123").await;
    call(&t.app, "POST", "/api/users",
        Some(json!({"username": "opuser", "volume_limit_bytes": 5})), Some(&cox), Some(&sox)).await;
    let r = call(&t.app, "GET", "/api/users/export.csv", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("content-type").unwrap().to_str().unwrap().contains("text/csv"));
    assert!(r.text.starts_with("id,username,"), "{}", r.text);
    assert!(r.text.contains("later") && r.text.contains("opuser"));
    let r = call(&t.app, "GET", "/api/users/export.csv", None, Some(&cox), None).await;
    assert!(r.text.contains("opuser") && !r.text.contains("later"), "operator CSV scoped: {}", r.text);

    // Maintenance disables expired + volume-exceeded, logs events, idempotent.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "gone", "expires_at": vireon::now() - 60})), c, s).await;
    let gone = r.body["id"].as_i64().unwrap();
    assert_eq!(r.body["status"], "expired");
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "full", "volume_limit_bytes": 100})), c, s).await;
    let full = r.body["id"].as_i64().unwrap();
    {
        let pool = t.state.pool().await;
        sqlx::query("UPDATE users SET upload_bytes=100 WHERE id=?").bind(full)
            .execute(&pool).await.unwrap();
    }
    // Operator cannot run maintenance.
    let r = call(&t.app, "POST", "/api/users/maintenance", None, Some(&cox), Some(&sox)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "POST", "/api/users/maintenance", None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["disabled"], 2);
    assert_eq!(r.body["expired"], 1);
    assert_eq!(r.body["volume_exceeded"], 1);
    for id in [gone, full] {
        let r = call(&t.app, "GET", &format!("/api/users/{id}"), None, c, None).await;
        assert_eq!(r.body["status"], "disabled");
        let acts: Vec<&str> = r.body["events"].as_array().unwrap()
            .iter().map(|e| e["action"].as_str().unwrap()).collect();
        assert!(acts.contains(&"maintenance_disable"), "{acts:?}");
    }
    let r = call(&t.app, "POST", "/api/users/maintenance", None, c, s).await;
    assert_eq!(r.body["disabled"], 0, "maintenance idempotent");
}

// ---------- Stage 3: telemetry ingest / connections ----------

#[tokio::test]
async fn telemetry_ingest_auth_usage_device_limit_expired_ack() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "alice", "device_limit": 1})), c, s).await;
    let alice = r.body["id"].as_i64().unwrap();
    assert_eq!(r.body["online"], false);
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "gone", "expires_at": vireon::now() - 60})), c, s).await;
    assert_eq!(r.status, StatusCode::OK);

    // No token configured yet: ingest refused; status says so.
    let snap = json!({"connections": []});
    let r = call_ingest(&t.app, "/api/telemetry/ingest", snap.clone(), Some("whatever")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(&t.app, "GET", "/api/telemetry/status", None, c, None).await;
    assert_eq!(r.body["token_configured"], false);
    let r = call(&t.app, "GET", "/api/settings", None, c, None).await;
    assert_eq!(r.body["telemetry_token_configured"], false);

    let token = rotate_telemetry_token(&t.app, c, s).await;
    // Settings/status never leak the token.
    let r = call(&t.app, "GET", "/api/settings", None, c, None).await;
    assert_eq!(r.body["telemetry_token_configured"], true);
    assert!(!r.text.contains(&token), "settings must not leak ingest token");
    // Wrong / missing token -> 401.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", snap.clone(), Some("wrong-token")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call_ingest(&t.app, "/api/telemetry/ingest", snap.clone(), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let now = vireon::now();
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "a1", "username": "alice", "ip": "203.0.113.7",
         "protocol": "vless", "app": "v2rayNG", "device": "phone-1",
         "started_at": now - 300, "last_seen_at": now,
         "upload_delta": 1000, "download_delta": 2000},
        {"external_id": "a2", "username": "alice", "ip": "198.51.100.9",
         "protocol": "trojan", "device": "laptop-1",
         "started_at": now - 60, "last_seen_at": now,
         "upload_delta": 500, "download_delta": 500},
        {"external_id": "g1", "username": "gone", "ip": "192.0.2.4",
         "protocol": "vless", "started_at": now - 120, "last_seen_at": now,
         "upload_delta": 10, "download_delta": 10},
        {"external_id": "x1", "username": "ghost", "ip": "192.0.2.99",
         "protocol": "vless", "upload_delta": 1, "download_delta": 1},
    ]}), Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK, "ingest: {}", r.text);
    assert_eq!(r.body["accepted"], 3);
    assert_eq!(r.body["rejected"], 1);
    assert_eq!(r.body["rejected_usernames"][0], "ghost");
    let disconnect = r.body["disconnect"].as_array().unwrap().clone();
    let reason_of = |ext: &str| disconnect.iter()
        .find(|d| d["external_id"] == ext).map(|d| d["reason"].as_str().unwrap().to_string());
    // Newest device beyond limit=1 is excess; the older device stays.
    assert_eq!(reason_of("a2").as_deref(), Some("device_limit"), "{disconnect:?}");
    assert_eq!(reason_of("a1"), None);
    assert_eq!(reason_of("g1").as_deref(), Some("expired"));

    // Usage totals + last_* + online derived in detail and list.
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, c, None).await;
    assert_eq!(r.body["upload_bytes"], 1500);
    assert_eq!(r.body["download_bytes"], 2500);
    assert_eq!(r.body["online"], true);
    assert_eq!(r.body["active_connections"], 2);
    assert_eq!(r.body["distinct_devices"], 2);
    assert_eq!(r.body["last_protocol"], "trojan");
    assert!(r.body["last_ip"].as_str().is_some());
    assert!(r.body["last_seen_at"].as_i64().unwrap() >= now - 5);
    let acts: Vec<&str> = r.body["events"].as_array().unwrap()
        .iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert!(acts.contains(&"connection_first_seen"), "{acts:?}");
    let r = call(&t.app, "GET", "/api/users?search=alice", None, c, None).await;
    assert_eq!(r.body["items"][0]["online"], true);
    assert_eq!(r.body["items"][0]["active_connections"], 2);

    // Dashboard: online counts + traffic_daily received the deltas.
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.body["online_users"], 2, "{}", r.text);
    assert_eq!(r.body["active_connections"], 3);
    let daily = r.body["traffic_daily"].as_array().unwrap();
    assert_eq!(daily.last().unwrap()["bytes"], 4020);

    // Second report: deltas accumulate, no double-count of totals.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "a1", "username": "alice", "ip": "203.0.113.7",
         "protocol": "vless", "device": "phone-1", "last_seen_at": vireon::now(),
         "upload_delta": 100, "download_delta": 0},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1);
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, c, None).await;
    assert_eq!(r.body["upload_bytes"], 1600);
    // Connection history shows accumulated per-connection bytes.
    let r = call(&t.app, "GET", &format!("/api/users/{alice}/connections"), None, c, None).await;
    assert_eq!(r.body["total"], 2);
    let a1 = r.body["items"].as_array().unwrap().iter()
        .find(|x| x["external_id"] == "a1").unwrap().clone();
    assert_eq!(a1["upload_bytes"], 1100);
    assert_eq!(a1["app"], "v2rayNG");
    assert_eq!(a1["online"], true);

    // Ack the device-limit disconnect; unknown id counted separately.
    let r = call_ingest(&t.app, "/api/telemetry/ack",
        json!({"external_ids": ["a2", "nope"]}), Some(&token)).await;
    assert_eq!(r.body["acked"], 1);
    assert_eq!(r.body["unknown"], 1);
    let r = call(&t.app, "GET", "/api/connections?status=active", None, c, None).await;
    let exts: Vec<&str> = r.body["items"].as_array().unwrap()
        .iter().map(|x| x["external_id"].as_str().unwrap()).collect();
    assert!(exts.contains(&"a1") && !exts.contains(&"a2"), "{exts:?}");
    let r = call(&t.app, "GET", "/api/connections?status=ended", None, c, None).await;
    assert_eq!(r.body["total"], 1);
    assert_eq!(r.body["items"][0]["external_id"], "a2");
    // Ack with wrong token refused.
    let r = call_ingest(&t.app, "/api/telemetry/ack",
        json!({"external_ids": ["a1"]}), Some("wrong")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn presence_idle_goes_offline_everywhere() {
    // Regression: online/offline always showed online. A user whose
    // last traffic is older than the 120s window (or whose entry
    // ended) must be offline in detail, list, connections and
    // dashboard; fresh traffic flips them back online.
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "idle"})), c, s).await;
    let idle = r.body["id"].as_i64().unwrap();
    let token = rotate_telemetry_token(&t.app, c, s).await;
    let now = vireon::now();
    // Stale not-ended stats entry (traffic 10 minutes ago).
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "stats:idle", "username": "idle",
         "started_at": now - 900, "last_seen_at": now - 600,
         "upload_delta": 10, "download_delta": 10},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1);
    let r = call(&t.app, "GET", &format!("/api/users/{idle}"), None, c, None).await;
    assert_eq!(r.body["online"], false, "stale user online: {}", r.text);
    assert_eq!(r.body["active_connections"], 0);
    let r = call(&t.app, "GET", "/api/users?search=idle", None, c, None).await;
    assert_eq!(r.body["items"][0]["online"], false);
    let r = call(&t.app, "GET", "/api/connections?status=active", None, c, None).await;
    assert_eq!(r.body["total"], 0, "stale row in active list: {}", r.text);
    let r = call(&t.app, "GET", "/api/connections?status=all", None, c, None).await;
    assert_eq!(r.body["items"][0]["online"], false);
    assert_eq!(r.body["items"][0]["stale"], true);
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.body["online_users"], 0);
    assert_eq!(r.body["active_connections"], 0);
    // Fresh traffic -> online everywhere.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "stats:idle", "username": "idle",
         "last_seen_at": vireon::now(), "upload_delta": 5, "download_delta": 5},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1);
    let r = call(&t.app, "GET", &format!("/api/users/{idle}"), None, c, None).await;
    assert_eq!(r.body["online"], true);
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.body["online_users"], 1);
    // Ended (even with a fresh timestamp) -> offline immediately.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "stats:idle", "username": "idle", "ended": true,
         "last_seen_at": vireon::now(), "upload_delta": 0, "download_delta": 0},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1);
    let r = call(&t.app, "GET", &format!("/api/users/{idle}"), None, c, None).await;
    assert_eq!(r.body["online"], false, "ended user online: {}", r.text);
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    assert_eq!(r.body["online_users"], 0);
    // Legacy core alias user<id> (stale agent username_map) and
    // case-different panel username both canonicalize to the user:
    // traffic delta -> online in Connections, ended -> offline.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": format!("stats:user{idle}"), "username": format!("user{idle}"),
         "last_seen_at": vireon::now(), "upload_delta": 7, "download_delta": 8},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1, "alias ingest: {}", r.text);
    assert_eq!(r.body["rejected"], 0);
    let r = call(&t.app, "GET", "/api/connections?status=active", None, c, None).await;
    assert_eq!(r.body["total"], 1, "alias user not active: {}", r.text);
    assert_eq!(r.body["items"][0]["username"], "idle");
    assert_eq!(r.body["items"][0]["online"], true);
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "stats:IDLE", "username": "IDLE", "ended": true,
         "last_seen_at": vireon::now(), "upload_delta": 0, "download_delta": 0},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1);
    // The alias row is still fresh; end it too, then offline.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": format!("stats:user{idle}"), "username": format!("user{idle}"),
         "ended": true, "last_seen_at": vireon::now(),
         "upload_delta": 0, "download_delta": 0},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 1);
    let r = call(&t.app, "GET", "/api/connections?status=active", None, c, None).await;
    assert_eq!(r.body["total"], 0, "ended alias still active: {}", r.text);
    let r = call(&t.app, "GET", &format!("/api/users/{idle}"), None, c, None).await;
    assert_eq!(r.body["online"], false);
}

#[tokio::test]
async fn telemetry_rbac_scoping_and_disconnect_request() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    make_operator(&t.app, c, s, json!({"username": "op1", "password": "password123", "role": "operator"})).await;
    make_operator(&t.app, c, s, json!({"username": "op2", "password": "password123", "role": "operator"})).await;
    make_operator(&t.app, c, s, json!({"username": "look", "password": "password123", "role": "viewer"})).await;
    let (c1, s1) = login_as(&t.app, "op1", "password123").await;
    let (c2, s2) = login_as(&t.app, "op2", "password123").await;
    let (cv, sv) = login_as(&t.app, "look", "password123").await;
    let r = call(&t.app, "POST", "/api/users", Some(json!({"username": "alice"})),
        Some(&c1), Some(&s1)).await;
    let alice = r.body["id"].as_i64().unwrap();
    let r = call(&t.app, "POST", "/api/users", Some(json!({"username": "bob"})),
        Some(&c2), Some(&s2)).await;
    let bob = r.body["id"].as_i64().unwrap();

    // Operator/viewer cannot rotate or read telemetry status.
    for (cc, ss) in [(Some(c1.as_str()), Some(s1.as_str())), (Some(cv.as_str()), Some(sv.as_str()))] {
        let r = call(&t.app, "POST", "/api/telemetry/token/rotate", None, cc, ss).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        let r = call(&t.app, "GET", "/api/telemetry/status", None, cc, None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    let token = rotate_telemetry_token(&t.app, c, s).await;
    let now = vireon::now();
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({"connections": [
        {"external_id": "a1", "username": "alice", "ip": "203.0.113.7",
         "protocol": "vless", "started_at": now - 60, "last_seen_at": now},
        {"external_id": "b1", "username": "bob", "ip": "198.51.100.2",
         "protocol": "vless", "started_at": now - 60, "last_seen_at": now},
    ]}), Some(&token)).await;
    assert_eq!(r.body["accepted"], 2);
    assert_eq!(r.body["disconnect"].as_array().unwrap().len(), 0);

    // Operator sees only own users' connections + dashboard counts.
    let r = call(&t.app, "GET", "/api/connections", None, Some(&c1), None).await;
    assert_eq!(r.body["total"], 1);
    assert_eq!(r.body["items"][0]["username"], "alice");
    let alice_conn = r.body["items"][0]["id"].as_i64().unwrap();
    let r = call(&t.app, "GET", "/api/dashboard", None, Some(&c1), None).await;
    assert_eq!(r.body["online_users"], 1);
    assert_eq!(r.body["active_connections"], 1);
    assert!(r.body["tls"].is_null(), "operator dashboard has no host TLS block");
    // Cross-operator history/disconnect are 404; viewer denied outright.
    let r = call(&t.app, "GET", &format!("/api/users/{bob}/connections"), None, Some(&c1), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&t.app, "GET", "/api/connections", None, Some(&c2), None).await;
    let bob_conn = r.body["items"][0]["id"].as_i64().unwrap();
    let r = call(&t.app, "POST", &format!("/api/connections/{bob_conn}/disconnect"),
        None, Some(&c1), Some(&s1)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    for uri in ["/api/connections".to_string(), format!("/api/users/{alice}/connections")] {
        let r = call(&t.app, "GET", &uri, None, Some(&cv), None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "viewer {uri}");
    }
    // Viewer user detail: online visible, IP masked.
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, Some(&cv), None).await;
    assert_eq!(r.body["online"], true);
    assert!(r.body["last_ip"].is_null(), "viewer must not see IP: {}", r.text);

    // Disconnect request: honest message, idempotent, agent gets it
    // on next ingest, ack ends it and logs the event.
    let r = call(&t.app, "POST", &format!("/api/connections/{alice_conn}/disconnect"),
        None, Some(&c1), Some(&s1)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["connection"]["status"], "disconnect_requested");
    assert!(r.body["message"].as_str().unwrap().contains("core agent"));
    let r = call(&t.app, "POST", &format!("/api/connections/{alice_conn}/disconnect"),
        None, Some(&c1), Some(&s1)).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call_ingest(&t.app, "/api/telemetry/ingest",
        json!({"connections": []}), Some(&token)).await;
    let d = r.body["disconnect"].as_array().unwrap().clone();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["external_id"], "a1");
    assert_eq!(d[0]["reason"], "admin_requested");
    let r = call_ingest(&t.app, "/api/telemetry/ack",
        json!({"acks": [{"external_id": "a1"}]}), Some(&token)).await;
    assert_eq!(r.body["acked"], 1);
    let r = call(&t.app, "GET", &format!("/api/users/{alice}"), None, c, None).await;
    let acts: Vec<&str> = r.body["events"].as_array().unwrap()
        .iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert!(acts.contains(&"disconnect_requested"), "{acts:?}");
    assert!(acts.contains(&"disconnect_acked"), "{acts:?}");
    // Disconnecting an ended connection reports already_ended.
    let r = call(&t.app, "POST", &format!("/api/connections/{alice_conn}/disconnect"),
        None, c, s).await;
    assert_eq!(r.body["already_ended"], true);
}

// ---------- Stage 4: monitoring ----------

#[tokio::test]
async fn monitoring_history_log_filter_and_tls_unknown() {
    let dir = std::env::temp_dir().join(format!("vireon-logtest-{}", vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("vireon.log");
    std::fs::write(&log_file, "\
2026-01-01 INFO panel started\n\
2026-01-01 ERROR db connection failed\n\
2026-01-01 WARN disk almost full\n\
2026-01-01 INFO heartbeat ok\n\
2026-01-01 ERROR telemetry ingest rejected\n").unwrap();
    let t = test_app_with_log(Some(log_file)).await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));

    // Seed a previous sample 60s ago so the next sample computes a rate.
    {
        let pool = t.state.pool().await;
        sqlx::query(
            "INSERT INTO resource_samples(sampled_at,cpu_percent,memory_used_bytes,memory_total_bytes,\
             disk_used_bytes,disk_total_bytes,rx_bytes,tx_bytes,source) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(vireon::now() - 60).bind(12.5).bind(100).bind(1000)
            .bind(50).bind(1000).bind(0).bind(0).bind("proc")
            .execute(&pool).await.unwrap();
    }
    let r = call(&t.app, "GET", "/api/server/resources/history?hours=24", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let items = r.body["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2, "seed + fresh sample: {}", r.text);
    assert_eq!(items[0]["cpu_percent"], 12.5);
    assert!(items[1]["rx_rate_bytes_per_sec"].is_number(),
        "rate vs previous sample: {}", r.text);
    assert!(r.body["network"]["rx_rate_bytes_per_sec"].is_number());
    // Throttled: an immediate second call inserts no new sample.
    let r = call(&t.app, "GET", "/api/server/resources/history?hours=24", None, c, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 2);
    // Dashboard/server stats carry live rate + resource source.
    let r = call(&t.app, "GET", "/api/server", None, c, None).await;
    assert!(r.body["network"]["rx_bytes"].is_number());
    assert!(["proc", "cgroup_v2"].contains(&r.body["resource_source"].as_str().unwrap()));

    // Log search + level filter.
    let r = call(&t.app, "GET", "/api/server/logs?level=error", None, c, None).await;
    assert_eq!(r.body["matched"], 2, "{}", r.text);
    assert_eq!(r.body["logs"].as_array().unwrap().len(), 2);
    let r = call(&t.app, "GET", "/api/server/logs?q=DISK", None, c, None).await;
    assert_eq!(r.body["matched"], 1);
    assert!(r.body["logs"][0].as_str().unwrap().contains("disk"));
    let r = call(&t.app, "GET", "/api/server/logs?q=telemetry&level=error", None, c, None).await;
    assert_eq!(r.body["matched"], 1);
    let r = call(&t.app, "GET", "/api/server/logs?q=telemetry&level=info", None, c, None).await;
    assert_eq!(r.body["matched"], 0);
    let r = call(&t.app, "GET", "/api/server/logs", None, c, None).await;
    assert_eq!(r.body["matched"], 5);

    // TLS: unconfigured -> unknown; bogus path -> unknown, never guessed,
    // and no TLS alert is invented on the dashboard.
    let r = call(&t.app, "GET", "/api/server", None, c, None).await;
    assert_eq!(r.body["tls"]["configured"], false);
    assert_eq!(r.body["tls"]["status"], "unknown");
    assert!(r.body["tls"]["days_left"].is_null());
    let r = call(&t.app, "PUT", "/api/settings",
        Some(json!({"tls_cert_path": "/nonexistent/cert.pem"})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["tls_cert_path"], "/nonexistent/cert.pem");
    let r = call(&t.app, "GET", "/api/server", None, c, None).await;
    assert_eq!(r.body["tls"]["configured"], true);
    assert_eq!(r.body["tls"]["status"], "unknown");
    assert!(r.body["tls"]["expires_at"].is_null());
    let r = call(&t.app, "GET", "/api/dashboard", None, c, None).await;
    let alerts = r.body["alerts"].as_array().unwrap();
    assert!(!alerts.iter().any(|a| a["type"].as_str().unwrap_or("").starts_with("tls")),
        "no invented TLS alert: {alerts:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- Stages 5-8: sub page, maintenance, security, upgrade ----------

async fn call_h(app: &Router, method: &str, uri: &str, body: Option<Value>,
                cookie: Option<&str>, csrf: Option<&str>,
                extra: &[(&str, &str)]) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie { builder = builder.header("cookie", c); }
    if let Some(t) = csrf { builder = builder.header("x-csrf-token", t); }
    for (k, v) in extra { builder = builder.header(*k, *v); }
    let req = match body {
        Some(b) => builder.header("content-type", "application/json")
            .body(Body::from(b.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 4_000_000).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, body, text, headers }
}

#[tokio::test]
async fn stage5_sub_page_states_guides_and_info() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let pool = t.state.pool().await;
    let now = vireon::now();

    // Active page: guides for Android/iOS/Windows, sub QR, initial volume.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "active1", "days": 30, "volume_gb": 10})), c, s).await;
    let token = r.body["subscription_token"].as_str().unwrap().to_string();
    let r = call_accept(&t.app, &format!("/sub/{token}"), "text/html").await;
    for needle in ["راهنمای نصب برنامه", "اندروید", "v2rayNG", "آیفون", "Streisand",
                   "ویندوز", "v2rayN", "QR لینک اشتراک", "حجم اولیه", "آپلود", "دانلود",
                   "روز باقی‌مانده", "تاریخ شروع", "تاریخ انقضا", "موقعیت سرور"] {
        assert!(r.text.contains(needle), "sub page missing {needle}");
    }
    let r = call(&t.app, "GET", &format!("/api/sub/{token}/info"), None, None, None).await;
    assert_eq!(r.body["initial_bytes"], 10 * 1024 * 1024 * 1024i64);
    assert!(r.body["server_flag"].is_string());

    // Non-active states: page shows message, serves no configs; raw 403.
    for (name, sql) in [
        ("expired1", format!("UPDATE users SET expires_at={}, expiry_message='تمدید کنید' WHERE username='expired1'", now - 3600)),
        ("notstarted1", format!("UPDATE users SET start_at={} WHERE username='notstarted1'", now + 86_400)),
        ("volume1", "UPDATE users SET upload_bytes=volume_limit_bytes WHERE username='volume1'".to_string()),
        ("disabled1", "UPDATE users SET enabled=0 WHERE username='disabled1'".to_string()),
    ] {
        let r = call(&t.app, "POST", "/api/users",
            Some(json!({"username": name, "days": 30, "volume_gb": 1})), c, s).await;
        assert_eq!(r.status, StatusCode::OK, "{name}: {}", r.text);
        let token = r.body["subscription_token"].as_str().unwrap().to_string();
        sqlx::query(&sql).execute(&pool).await.unwrap();
        let r = call_accept(&t.app, &format!("/sub/{token}"), "text/html").await;
        assert_eq!(r.status, StatusCode::OK, "{name} page");
        assert!(!r.text.contains("vless://"), "{name} must serve no configs");
        assert!(!r.text.contains("data-copy-target="), "{name} no copy cards");
        assert!(r.text.contains("راهنمای نصب برنامه"), "{name} guides still shown");
        let r = call_accept(&t.app, &format!("/sub/{token}"), "*/*").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{name} raw");
        let r = call(&t.app, "GET", &format!("/api/sub/{token}/info"), None, None, None).await;
        assert_eq!(r.body["active_configs"], 0, "{name} info");
        assert_ne!(r.body["status"], "active", "{name} status");
    }
    // Custom expiry_message is shown for the expired user.
    let r = call(&t.app, "GET", "/api/users?search=expired1", None, c, None).await;
    assert_eq!(r.body["items"][0]["status"], "expired");
}

#[tokio::test]
async fn stage6_settings_maintenance_backup_warnings_cleanup() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    let pool = t.state.pool().await;

    let r = call(&t.app, "PUT", "/api/settings", Some(json!({
        "timezone": "Asia/Tehran", "panel_https": true, "data_retention_days": 30,
        "backup_schedule_enabled": true, "backup_interval_hours": 1,
        "backup_retention_count": 2,
        "notifications": {"disk": false, "expiry": true},
    })), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["backup_schedule_enabled"], true);
    assert_eq!(r.body["notifications"]["disk"], false);
    assert_eq!(r.body["notifications"]["volume"], true);
    assert_eq!(r.body["timezone"], "Asia/Tehran");
    // Invalid values rejected.
    for body in [json!({"backup_interval_hours": 0}),
                 json!({"update_url": "http://example.com/v.json"}),
                 json!({"notifications": {"bogus": true}}),
                 json!({"timezone": "bad zone!"})] {
        let r = call(&t.app, "PUT", "/api/settings", Some(body), c, s).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    }
    // Version check without update_url: no fake latest.
    let r = call(&t.app, "GET", "/api/version", None, c, None).await;
    assert_eq!(r.body["update_configured"], false);
    assert!(r.body["latest_version"].is_null());
    assert!(r.body["version"].is_string());

    // Scheduled backup via maintenance, retention keeps newest 2.
    for _ in 0..3 {
        let r = call(&t.app, "POST", "/api/settings/maintenance",
            Some(json!({"force_backup": true})), c, s).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.body["backup"]["ran"], true);
    }
    let scheduled: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM backups WHERE kind='scheduled'")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(scheduled, 2, "retention pruning keeps 2, never deletes last");
    let r = call(&t.app, "GET", "/api/backups", None, c, None).await;
    assert!(r.body["items"].as_array().unwrap().iter()
        .all(|b| b["kind"] == "scheduled"));

    // Expiry + volume warnings, deduped on the second pass.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "soon", "days": 1, "volume_gb": 1})), c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    sqlx::query("UPDATE users SET upload_bytes=? WHERE username='soon'")
        .bind(1024i64 * 1024 * 1024 * 95 / 100).execute(&pool).await.unwrap();
    let r = call(&t.app, "POST", "/api/settings/maintenance", Some(json!({})), c, s).await;
    let warnings = r.body["warnings"]["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 2, "expiry+volume: {}", r.text);
    let r = call(&t.app, "POST", "/api/settings/maintenance", Some(json!({})), c, s).await;
    assert_eq!(r.body["warnings"]["warnings"].as_array().unwrap().len(), 0);
    assert!(r.body["warnings"]["deduped"].as_i64().unwrap() >= 2);

    // Cleanup prunes old audit rows.
    sqlx::query("INSERT INTO audit_log(admin_id,action,target,detail,created_at) \
                 VALUES(NULL,'old.event','','',?)")
        .bind(vireon::now() - 100 * 86_400).execute(&pool).await.unwrap();
    let r = call(&t.app, "POST", "/api/settings/cleanup",
        Some(json!({"retention_days": 30})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["deleted"]["audit_log"].as_i64().unwrap() >= 1);

    // Operator cannot run maintenance or read version/sessions.
    make_operator(&t.app, c, s, json!({"username": "op6", "password": "password123",
        "role": "operator"})).await;
    let (oc, os) = login_as(&t.app, "op6", "password123").await;
    let r = call(&t.app, "POST", "/api/settings/maintenance", Some(json!({})),
        Some(&oc), Some(&os)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "GET", "/api/version", None, Some(&oc), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&t.app, "GET", "/api/auth/sessions", None, Some(&oc), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn stage7_security_headers_sessions_lockout() {
    let t = test_app().await;
    // Security headers everywhere.
    let r = call(&t.app, "GET", "/healthz", None, None, None).await;
    assert_eq!(r.headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(r.headers.get("x-frame-options").unwrap(), "DENY");
    assert!(r.headers.get("content-security-policy").unwrap()
        .to_str().unwrap().contains("frame-ancestors 'none'"));
    assert!(r.headers.get("referrer-policy").is_some());

    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    // Secure cookie behind HTTPS proxy header.
    let r = call_h(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})),
        None, None, &[("x-forwarded-proto", "https")]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("set-cookie").unwrap().to_str().unwrap().contains("Secure"));
    let cookie2 = session_cookie(&r);
    let csrf2 = r.body["csrf_token"].as_str().unwrap().to_string();

    // Sessions list: owner sees both, current flagged.
    let r = call(&t.app, "GET", "/api/auth/sessions", None, c, None).await;
    let items = r.body["items"].as_array().unwrap();
    assert!(items.len() >= 2, "sessions: {}", r.text);
    assert_eq!(items.iter().filter(|i| i["current"] == true).count(), 1);
    // Revoke the other session; it stops working.
    let other_id = items.iter().find(|i| i["current"] == false).unwrap()["id"].clone();
    let r = call(&t.app, "DELETE", &format!("/api/auth/sessions/{other_id}"),
        None, c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = call(&t.app, "GET", "/api/auth/me", None, Some(&cookie2), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let _ = csrf2;

    // Admin role: own sessions only, cannot force-logout others.
    let admin2 = make_operator(&t.app, c, s, json!({"username": "admin2",
        "password": "password123", "role": "admin"})).await;
    let admin2_id = admin2["id"].as_i64().unwrap();
    let (ac, as_) = login_as(&t.app, "admin2", "password123").await;
    let r = call(&t.app, "GET", "/api/auth/sessions", None, Some(&ac), None).await;
    assert!(r.body["items"].as_array().unwrap().iter()
        .all(|i| i["admin_id"] == admin2_id));
    let r = call(&t.app, "POST", "/api/auth/force-logout",
        Some(json!({"admin_id": 1})), Some(&ac), Some(&as_)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Owner force-logouts admin2.
    let r = call(&t.app, "POST", "/api/auth/force-logout",
        Some(json!({"admin_id": admin2_id})), c, s).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["revoked"].as_i64().unwrap() >= 1);
    let r = call(&t.app, "GET", "/api/auth/me", None, Some(&ac), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Persistent lockout per username+IP.
    for _ in 0..5 {
        let r = call_h(&t.app, "POST", "/api/auth/login",
            Some(json!({"username": "admin", "password": "wrong-password"})),
            None, None, &[("x-forwarded-for", "203.0.113.9")]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = call_h(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})),
        None, None, &[("x-forwarded-for", "203.0.113.9")]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "locked for that IP");
    let r = call_h(&t.app, "POST", "/api/auth/login",
        Some(json!({"username": "admin", "password": "password123"})),
        None, None, &[("x-forwarded-for", "198.51.100.7")]).await;
    assert_eq!(r.status, StatusCode::OK, "other IP not locked: {}", r.text);
    let pool = t.state.pool().await;
    let attempts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM login_attempts WHERE username='admin' AND success=0")
        .fetch_one(&pool).await.unwrap();
    assert!(attempts >= 5, "attempts persisted: {attempts}");
    let failed_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action='auth.login_failed'")
        .fetch_one(&pool).await.unwrap();
    assert!(failed_audit >= 5);
}

#[tokio::test]
async fn stage7_api_rate_limit() {
    let dir = std::env::temp_dir().join(format!("vireon-test-{}-{}",
        std::process::id(), vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let mut state = vireon::make_state(dir.join("test.db"), dir.join("backups"))
        .await.unwrap();
    state.api_rate_limit_per_min = 3;
    let app = vireon::build_app(state);
    for i in 0..3 {
        let r = call(&app, "GET", "/api/auth/status", None, None, None).await;
        assert_eq!(r.status, StatusCode::OK, "request {i}");
    }
    let r = call(&app, "GET", "/api/auth/status", None, None, None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.get("retry-after").is_some());
    // Health probe is not rate limited.
    let r = call(&app, "GET", "/healthz", None, None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stage8_pre_migration_backup_snapshot() {
    let t = test_app().await;
    let (cookie, _csrf) = setup_admin(&t.app).await;
    let _ = cookie;
    // Up-to-date DB: reconnecting creates no snapshot.
    let db_path = t.dir.join("test.db");
    let pool = vireon::connect_db(&db_path).await.unwrap();
    pool.close().await;
    let snapshots = |dir: &PathBuf| std::fs::read_dir(dir).unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("pre-upgrade"))
        .count();
    assert_eq!(snapshots(&t.dir), 0);
    // Simulate a pending migration: snapshot must be taken before the
    // migration attempt (which then fails on the duplicate column,
    // proving the snapshot happens first and data stays intact).
    let pool = t.state.pool().await;
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version=5")
        .execute(&pool).await.unwrap();
    let result = vireon::connect_db(&db_path).await;
    assert!(result.is_err(), "re-running 0005 must fail on duplicate column");
    assert_eq!(snapshots(&t.dir), 1, "pre-upgrade snapshot written first");
}

#[tokio::test]
async fn speed_limits_crud_ingest_and_enforcement_honesty() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    // Create with Mbps (fractional) -> stored kbps, echoed both ways.
    let r = call(&t.app, "POST", "/api/users", Some(json!({
        "username": "slow", "speed_limit_up_mbps": 0.5, "speed_limit_down_mbps": 5
    })), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "create: {}", r.text);
    assert_eq!(r.body["speed_limit_up_kbps"], 500);
    assert_eq!(r.body["speed_limit_down_kbps"], 5000);
    assert_eq!(r.body["speed_limit_down_mbps"], 5.0);
    // No agent report yet: must not claim active.
    assert_eq!(r.body["speed_enforcement"], "unknown");
    let id = r.body["id"].as_i64().unwrap();
    // Invalid limits rejected, nothing mutated.
    for bad in [json!({"speed_limit_up_mbps": -1}), json!({"speed_limit_down_kbps": -5}),
                json!({"speed_limit_up_mbps": 99999})] {
        let r = call(&t.app, "PUT", &format!("/api/users/{id}"), Some(bad), c, s).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "bad limit: {}", r.text);
    }
    // Update down limit; change log records it.
    let r = call(&t.app, "PUT", &format!("/api/users/{id}"),
        Some(json!({"speed_limit_down_mbps": 2})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "update: {}", r.text);
    assert_eq!(r.body["speed_limit_down_kbps"], 2000);
    let r = call(&t.app, "GET", &format!("/api/users/{id}/events"), None, c, s).await;
    assert!(r.body["items"].as_array().unwrap().iter()
        .any(|e| e["action"] == "speed_limit"), "speed_limit event: {}", r.text);
    // Unlimited user.
    let r = call(&t.app, "POST", "/api/users",
        Some(json!({"username": "fast"})), c, s).await;
    assert_eq!(r.body["speed_limit_up_kbps"], 0);
    // Ingest returns limits for the agent; agent reports cannot enforce.
    let token = rotate_telemetry_token(&t.app, c, s).await;
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({
        "connections": [],
        "enforcement": {"mode": "none", "enforced_users": [],
                        "unenforced_users": ["slow"], "detail": "unmapped"}
    }), Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK, "ingest: {}", r.text);
    let limits = r.body["speed_limits"].as_array().unwrap();
    assert_eq!(limits.len(), 1, "only limited users: {}", r.text);
    assert_eq!(limits[0]["username"], "slow");
    assert_eq!(limits[0]["up_kbps"], 500);
    assert_eq!(limits[0]["down_kbps"], 2000);
    // Panel now honestly shows not_enforced for slow, unlimited for fast.
    let r = call(&t.app, "GET", "/api/users", None, c, s).await;
    let items = r.body["items"].as_array().unwrap();
    let slow = items.iter().find(|u| u["username"] == "slow").unwrap();
    let fast = items.iter().find(|u| u["username"] == "fast").unwrap();
    assert_eq!(slow["speed_enforcement"], "not_enforced");
    assert_eq!(fast["speed_enforcement"], "unlimited");
    // Agent then reports enforcement active.
    let r = call_ingest(&t.app, "/api/telemetry/ingest", json!({
        "connections": [],
        "enforcement": {"mode": "police", "enforced_users": ["slow"],
                        "unenforced_users": [], "detail": ""}
    }), Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&t.app, "GET", &format!("/api/users/{id}"), None, c, s).await;
    assert_eq!(r.body["speed_enforcement"], "active", "detail: {}", r.text);
    // Clearing limits back to unlimited.
    let r = call(&t.app, "PUT", &format!("/api/users/{id}"), Some(json!({
        "speed_limit_up_mbps": 0, "speed_limit_down_mbps": 0})), c, s).await;
    assert_eq!(r.body["speed_limit_up_kbps"], 0);
    let r = call(&t.app, "GET", &format!("/api/users/{id}"), None, c, s).await;
    assert_eq!(r.body["speed_enforcement"], "unlimited");
}

#[tokio::test]
async fn mtproto_shared_secret_and_sponsor_channel() {
    let t = test_app().await;
    let (cookie, csrf) = setup_admin(&t.app).await;
    let (c, s) = (Some(cookie.as_str()), Some(csrf.as_str()));
    // Sponsor channel + adtag + FakeTLS SNI save; bad adtag rejected.
    let r = call(&t.app, "PUT", "/api/protocols/mtproto",
        Some(json!({"settings": {"sni": "dl.google.com",
            "sponsor_channel": "@mychannel", "adtag": "not-hex"}})), c, s).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let adtag = "ab".repeat(16);
    let r = call(&t.app, "PUT", "/api/protocols/mtproto",
        Some(json!({"settings": {"sni": "dl.google.com",
            "sponsor_channel": "@mychannel", "adtag": adtag}})), c, s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["settings"]["sponsor_channel"], "@mychannel");
    assert_eq!(r.body["settings"]["sponsor_active"], true);
    assert_eq!(r.body["settings"]["mtproto_secret_configured"], true);
    assert!(!r.text.contains("proto_mtproto_secret"), "{}", r.text);
    // Two users get the SAME tg secret (shared core secret).
    let mut secrets = vec![];
    for name in ["mtuser1", "mtuser2"] {
        let r = call(&t.app, "POST", "/api/users",
            Some(json!({"username": name})), c, s).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let id = r.body["id"].as_i64().unwrap();
        let r = call(&t.app, "GET", &format!("/api/users/{id}/links"), None, c, None).await;
        let link = r.body["links"]["mtproto"].as_str().unwrap().to_string();
        assert!(link.contains("secret=ee"), "{link}");
        secrets.push(link.split("secret=").nth(1).unwrap().to_string());
    }
    assert_eq!(secrets[0], secrets[1], "mtproto secret must be shared");
    // Server config = mtg shape with sponsor adtag in TOML.
    let r = call(&t.app, "GET", "/api/protocols/mtproto/server-config", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let cfg = &r.body["config"];
    assert_eq!(cfg["engine"], "mtg");
    assert_eq!(cfg["sponsor_active"], true);
    assert!(cfg["mtg_config_toml"].as_str().unwrap()
        .contains(&format!("adtag = \"{}\"", "ab".repeat(16))), "{cfg}");
    assert!(cfg["secret"].as_str().unwrap().starts_with("ee"));
    assert!(cfg["secret"].as_str().unwrap().contains(&secrets[0][2..34]));
    // No per-user shape/secrets; TOML also at top level for deploy tooling.
    assert!(cfg.get("users").is_none(), "mtproto per-user entries: {cfg}");
    assert_eq!(r.body["mtg_config_toml"], cfg["mtg_config_toml"]);
    assert!(r.body["mtg_config_toml"].as_str().unwrap().contains("secret = \""));
}

#[tokio::test]
async fn speedtest_auth_start_and_cooldown() {
    // Point the measurement host at loopback so the background job
    // fails fast instead of reaching the internet from tests.
    std::env::set_var("VIREON_SPEEDTEST_HOST", "127.0.0.1");
    let t = test_app().await;
    // Unauthenticated: both read and start are refused.
    let r = call(&t.app, "GET", "/api/speedtest", None, None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    let r = call(&t.app, "POST", "/api/speedtest", None, None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    let (cookie, csrf) = setup_admin(&t.app).await;
    let c = Some(cookie.as_str());
    let s = Some(csrf.as_str());
    // Idle shape before any run.
    let r = call(&t.app, "GET", "/api/speedtest", None, c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["running"], false);
    assert!(r.body["items"].is_array());
    // Start: accepted, job running (or already finished fast).
    let r = call(&t.app, "POST", "/api/speedtest", None, c, s).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    assert!(r.body["started_at"].is_number(), "{}", r.text);
    // Immediate second start: conflict while running, or cooldown.
    let r = call(&t.app, "POST", "/api/speedtest", None, c, s).await;
    assert!(matches!(r.status, StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS),
        "second start must be rate-limited: {} {}", r.status, r.text);
    // Poll until finished (bounded): items carry honest statuses and
    // no fabricated speeds in this no-core/no-user test environment.
    let mut done = false;
    for _ in 0..100 {
        let r = call(&t.app, "GET", "/api/speedtest", None, c, None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        if r.body["running"] == false && r.body["finished_at"].is_number() {
            let items = r.body["items"].as_array().unwrap();
            assert!(!items.is_empty(), "seeded configs must be listed: {}", r.text);
            for item in items {
                assert!(matches!(item["status"].as_str(),
                    Some("ok" | "error" | "unsupported")), "{item}");
                if item["status"] != "ok" {
                    assert!(item["download_mbps"].is_null(),
                        "no fake speed for non-ok item: {item}");
                }
            }
            assert!(r.body["baseline"].is_object(), "{}", r.text);
            done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(done, "speed test job did not finish");
    std::env::remove_var("VIREON_SPEEDTEST_HOST");
}
