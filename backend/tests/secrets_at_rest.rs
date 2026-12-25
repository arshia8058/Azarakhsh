//! Secrets-at-rest integration test. Single test in this binary on
//! purpose: it mutates VIREON_SECRET_KEY / VIREON_SECRET_FILE process
//! env, which must not race other tests.
//!
//! Covers: plaintext rows encrypted on startup when a server key file
//! is configured (idempotently, plaintext gone from the raw DB file),
//! config generation/subscription links still returning the correct
//! plaintext values, new writes encrypted, and wrong key / missing
//! key / tampered ciphertext failing startup with a clear error.
use axum::{body::Body, extract::{Path, Query, State}, http::{Request, StatusCode}, Router};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use serde_json::{json, Value};
use sqlx::Row;
use tower::ServiceExt;

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>,
              cookie: Option<&str>, csrf: Option<&str>) -> (StatusCode, Value, String) {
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
    let cookie = resp.headers().get("set-cookie")
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
        .unwrap_or_default();
    let bytes = axum::body::to_bytes(resp.into_body(), 4_000_000).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookie)
}

#[tokio::test]
async fn secrets_encrypted_at_rest_migration_and_errors() {
    std::env::remove_var("VIREON_SECRET_KEY");
    std::env::remove_var("VIREON_SECRET_FILE");
    let dir = std::env::temp_dir().join(format!("vireon-secrets-test-{}-{}",
        std::process::id(), vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("test.db");

    // Known plaintext secrets (legacy DB, no key configured yet).
    let vless_uuid = "11111111-2222-4333-8444-555555555555";
    let trojan_pw = "trojan-plain-pw-123";
    let ss_pw = "ss-plain-pw-456";
    let wg_priv = B64.encode([42u8; 32]);
    let wg_server_priv = B64.encode([7u8; 32]);
    let telegram = "999999:telegram-plain-token";
    let reality_priv = "reality-plain-private-key";
    let obfs_pw = "obfs-plain-pw-789";
    let plaintexts = [vless_uuid, trojan_pw, ss_pw, &wg_priv, &wg_server_priv,
                      telegram, reality_priv, obfs_pw];

    let pool = vireon::connect_db(&db).await.unwrap();
    sqlx::query("INSERT INTO users(id,username,created_at,updated_at) VALUES(1,'alice',0,0)")
        .execute(&pool).await.unwrap();
    for (proto, cred, extra) in [
        ("vless", vless_uuid.to_string(), json!({})),
        ("vmess", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string(), json!({})),
        ("trojan", trojan_pw.to_string(), json!({})),
        ("shadowsocks", ss_pw.to_string(), json!({"method": "chacha20-ietf-poly1305"})),
        ("wireguard", wg_priv.clone(),
         json!({"public_key": B64.encode([43u8; 32]), "address": "10.66.0.2/32"})),
        ("mtproto", "0123456789abcdef0123456789abcdef".to_string(), json!({})),
    ] {
        sqlx::query("INSERT INTO user_protocols(user_id,protocol,credential,extra_json,enabled) VALUES(1,?,?,?,1)")
            .bind(proto).bind(&cred).bind(extra.to_string())
            .execute(&pool).await.unwrap();
    }
    for (k, v) in [("host", "example.org"), ("telegram_token", telegram),
                   ("wg_server_private", &wg_server_priv),
                   ("proto_hysteria2_obfs_password", obfs_pw)] {
        sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) \
                     ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            .bind(k).bind(v).execute(&pool).await.unwrap();
    }
    sqlx::query("UPDATE inbounds SET security='reality',sni='example.org',extra_json=? \
                 WHERE protocol='vless'")
        .bind(json!({"reality_public_key": "reality-public",
                     "reality_private_key": reality_priv,
                     "reality_short_id": "ab12"}).to_string())
        .execute(&pool).await.unwrap();
    pool.close().await;

    // Configure the server key file (installer shape) and restart:
    // startup migration must encrypt every plaintext secret row.
    let key_file = dir.join("secret.key");
    std::fs::write(&key_file, format!("{}\n", "ab".repeat(32))).unwrap();
    std::env::set_var("VIREON_SECRET_FILE", &key_file);
    let pool = vireon::connect_db(&db).await.unwrap();

    let rows = sqlx::query("SELECT protocol,credential FROM user_protocols WHERE user_id=1")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(rows.len(), 6);
    for r in &rows {
        let stored: String = r.get("credential");
        assert!(stored.starts_with("enc:v1:"), "{} not encrypted: {stored}",
                r.get::<String, _>("protocol"));
    }
    let cred_of = |proto: &str| -> String {
        let stored: String = rows.iter()
            .find(|r| r.get::<String, _>("protocol") == proto).unwrap().get("credential");
        vireon::secrets::decrypt_secret(&stored).unwrap()
    };
    assert_eq!(cred_of("vless"), vless_uuid);
    assert_eq!(cred_of("trojan"), trojan_pw);
    assert_eq!(cred_of("wireguard"), wg_priv);
    for (k, want) in [("telegram_token", telegram),
                      ("wg_server_private", wg_server_priv.as_str()),
                      ("proto_hysteria2_obfs_password", obfs_pw)] {
        let stored: String = sqlx::query_scalar("SELECT value FROM settings WHERE key=?")
            .bind(k).fetch_one(&pool).await.unwrap();
        assert!(stored.starts_with("enc:v1:"), "{k} not encrypted");
        assert_eq!(vireon::secrets::decrypt_secret(&stored).unwrap(), want);
    }
    let extra: String = sqlx::query_scalar(
        "SELECT extra_json FROM inbounds WHERE protocol='vless'")
        .fetch_one(&pool).await.unwrap();
    assert!(!extra.contains(reality_priv), "reality key plaintext in extra_json");
    assert!(extra.contains("enc:v1:"));

    // Config generation still returns the correct plaintext values.
    let links: std::collections::HashMap<String, String> =
        vireon::subscriptions::build_links(&pool, &json!({"id": 1, "username": "alice"}))
            .await.unwrap().into_iter().collect();
    assert!(links["vless"].contains(vless_uuid), "{}", links["vless"]);
    assert!(links["trojan"].contains(trojan_pw), "{}", links["trojan"]);
    let ss_userinfo = links["shadowsocks"].trim_start_matches("ss://")
        .split('@').next().unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(ss_userinfo).unwrap(),
               format!("chacha20-ietf-poly1305:{ss_pw}").as_bytes());
    let wg_priv_enc = wg_priv.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    assert!(links["wireguard"].contains(&wg_priv_enc), "{}", links["wireguard"]);
    assert!(links["wireguard"].contains("publickey="), "{}", links["wireguard"]);
    // MTProto: link carries the SHARED core secret (mtg = one
    // secret), never the per-user credential.
    assert!(links["mtproto"].starts_with("tg://proxy?"), "{}", links["mtproto"]);
    assert!(!links["mtproto"].contains("0123456789abcdef0123456789abcdef"));
    for link in links.values() {
        assert!(!link.contains("enc:v1:"), "ciphertext leaked into link: {link}");
    }
    pool.close().await;

    // Plaintext is gone from the raw DB file (post-migration VACUUM).
    let raw = std::fs::read(&db).unwrap();
    for plain in plaintexts {
        assert!(!raw.windows(plain.len()).any(|w| w == plain.as_bytes()),
                "plaintext {plain} still in DB file");
    }

    // Idempotent: restarting with the same key changes nothing.
    let snapshot = |pool: &sqlx::SqlitePool| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT credential FROM user_protocols ORDER BY protocol")
                .fetch_all(&pool).await.unwrap()
        }
    };
    let pool = vireon::connect_db(&db).await.unwrap();
    let before = snapshot(&pool).await;
    pool.close().await;
    let state = vireon::make_state(db.clone(), dir.join("backups")).await.unwrap();
    let pool = state.pool().await;
    assert_eq!(snapshot(&pool).await, before, "migration not idempotent");

    // Core config (sing-box; xray sidecar is xhttp-only) decrypts
    // reality key + user passwords.
    let owner = axum::Extension(vireon::auth::AdminCtx {
        admin_id: 1, username: "admin".into(), role: "owner".into(),
        quota_volume_bytes: 0, quota_users: 0, credit_expires_at: None });
    let cfg = vireon::inbounds::core_config(
        State(state.clone()), owner.clone(),
        Query(vireon::inbounds::ConfigQuery { engine: Some("singbox".into()) }),
    ).await.unwrap().0;
    let cfg_text = cfg.to_string();
    assert!(cfg_text.contains(reality_priv), "reality key missing from core config");
    assert!(cfg_text.contains(trojan_pw), "trojan pw missing from core config");
    assert!(!cfg_text.contains("enc:v1:"), "ciphertext in core config");
    // Per-protocol server config decrypts too; owner/admin gets the
    // REAL WG server key (sync scripts install it), operator denied.
    let trojan_cfg = vireon::protocols::get_server_config(
        State(state.clone()), owner.clone(),
        Path("trojan".to_string())).await.unwrap().0;
    assert!(trojan_cfg.to_string().contains(trojan_pw));
    let wg_cfg = vireon::protocols::get_server_config(
        State(state.clone()), owner.clone(),
        Path("wireguard".to_string())).await.unwrap().0;
    assert_eq!(wg_cfg["config"]["private_key"], wg_server_priv);
    let operator = axum::Extension(vireon::auth::AdminCtx {
        admin_id: 2, username: "op".into(), role: "operator".into(),
        quota_volume_bytes: 0, quota_users: 0, credit_expires_at: None });
    assert!(vireon::protocols::get_server_config(
        State(state.clone()), operator,
        Path("wireguard".to_string())).await.is_err());

    // New writes are encrypted: API-created user + reality inbound.
    let app = vireon::build_app(state.clone());
    let (status, body, cookie) = call(&app, "POST", "/api/auth/setup",
        Some(json!({"username": "admin", "password": "password123"})), None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    let (status, body, _) = call(&app, "POST", "/api/users",
        Some(json!({"username": "bob"})), Some(&cookie), Some(&csrf)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bob_id = body["id"].as_i64().unwrap();
    let bob_creds: Vec<String> = sqlx::query_scalar(
        "SELECT credential FROM user_protocols WHERE user_id=?")
        .bind(bob_id).fetch_all(&pool).await.unwrap();
    // 8 protocol rows; Sudoku is opt-in, so its credential is the
    // empty placeholder (no key derived) and the rest (incl.
    // gated Hysteria2) are encrypted.
    assert_eq!(bob_creds.len(), 8);
    assert_eq!(bob_creds.iter().filter(|c| c.is_empty()).count(), 1);
    assert!(bob_creds.iter().filter(|c| !c.is_empty())
                .all(|c| c.starts_with("enc:v1:")),
            "new user credentials not encrypted: {bob_creds:?}");
    let (status, body, _) = call(&app, "POST", "/api/inbounds",
        Some(json!({"tag": "vless-reality-2", "protocol": "vless",
                    "transport": "tcp", "security": "reality", "port": 9443,
                    "sni": "example.org",
                    "extra": {"reality_public_key": "pub2",
                              "reality_private_key": "reality-new-private",
                              "reality_short_id": "cd34"}})),
        Some(&cookie), Some(&csrf)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["extra"]["reality_private_key"], "***");
    let extra2: String = sqlx::query_scalar(
        "SELECT extra_json FROM inbounds WHERE tag='vless-reality-2'")
        .fetch_one(&pool).await.unwrap();
    assert!(!extra2.contains("reality-new-private"));
    assert!(extra2.contains("enc:v1:"));
    drop(app);
    state.pool.write().await.close().await;

    // Wrong key: clear startup error, no plaintext fallback.
    std::env::set_var("VIREON_SECRET_KEY", "cd".repeat(32));
    let err = vireon::connect_db(&db).await.unwrap_err().to_string();
    assert!(err.contains("decrypt"), "wrong-key error unclear: {err}");
    std::env::remove_var("VIREON_SECRET_KEY");

    // Missing key with encrypted rows: clear startup error.
    std::env::remove_var("VIREON_SECRET_FILE");
    let err = vireon::connect_db(&db).await.unwrap_err().to_string();
    assert!(err.contains("encrypted") && err.contains("VIREON_SECRET"),
            "missing-key error unclear: {err}");

    // Tampered ciphertext: detected at startup (AEAD tag).
    std::env::set_var("VIREON_SECRET_FILE", &key_file);
    let raw_pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db))
        .await.unwrap();
    let stored: String = sqlx::query_scalar(
        "SELECT credential FROM user_protocols WHERE user_id=1 AND protocol='trojan'")
        .fetch_one(&raw_pool).await.unwrap();
    let mut bad = stored.clone();
    let last = bad.pop().unwrap();
    bad.push(if last == 'A' { 'B' } else { 'A' });
    sqlx::query("UPDATE user_protocols SET credential=? \
                 WHERE user_id=1 AND protocol='trojan'")
        .bind(&bad).execute(&raw_pool).await.unwrap();
    raw_pool.close().await;
    let err = vireon::connect_db(&db).await.unwrap_err().to_string();
    assert!(err.contains("decrypt"), "tamper error unclear: {err}");

    std::env::remove_var("VIREON_SECRET_FILE");
    let _ = std::fs::remove_dir_all(&dir);
}
