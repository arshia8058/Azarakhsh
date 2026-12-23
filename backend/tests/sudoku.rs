//! Sudoku independent-protocol integration test: verified gate,
//! no-master-key leak into subscription/Clash, sing-box exclusion,
//! and encrypted-at-rest per-user split keys. No proxy core is run.
use serde_json::json;

#[tokio::test]
async fn sudoku_verified_gate_and_no_master_leak() {
    std::env::remove_var("VIREON_SECRET_KEY");
    let dir = std::env::temp_dir().join(format!(
        "vireon-sudoku-test-{}-{}", std::process::id(), vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("test.db");
    let key_file = dir.join("secret.key");
    std::fs::write(&key_file, format!("{}\n", "cd".repeat(32))).unwrap();
    std::env::set_var("VIREON_SECRET_FILE", &key_file);

    let pool = vireon::connect_db(&db).await.unwrap();
    sqlx::query("INSERT INTO users(id,username,created_at,updated_at) VALUES(1,'alice',0,0)")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO user_protocols(user_id,protocol,credential,extra_json,enabled) \
                 VALUES(1,'sudoku','','{}',1)")
        .execute(&pool).await.unwrap();
    for (k, v) in [("host", "example.org"),
                   ("proto_sudoku_enabled", "1"),
                   ("proto_sudoku_verified", "0"),
                   ("proto_sudoku_httpmask_mode", "ws"),
                   ("port_sudoku", "8447")] {
        sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) \
                     ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            .bind(k).bind(v).execute(&pool).await.unwrap();
    }

    // Derive master + per-user split key (admin/server-config path).
    let (master_private, master_public, _ctl) =
        vireon::protocols::ensure_sudoku_master(&pool).await.unwrap();
    assert!(vireon::protocols::ensure_sudoku_user_credential(&pool, 1)
        .await.unwrap());

    // Stored credential and master private are encrypted at rest.
    let stored_cred: String = sqlx::query_scalar(
        "SELECT credential FROM user_protocols WHERE user_id=1 AND protocol='sudoku'")
        .fetch_one(&pool).await.unwrap();
    assert!(stored_cred.starts_with("enc:v1:"), "{stored_cred}");
    let split = vireon::secrets::decrypt_secret(&stored_cred).unwrap();
    assert_eq!(split.len(), 128);
    let stored_master: String = sqlx::query_scalar(
        "SELECT value FROM settings WHERE key='proto_sudoku_master_private'")
        .fetch_one(&pool).await.unwrap();
    assert!(stored_master.starts_with("enc:v1:"));
    assert!(!stored_master.contains(&master_private));

    let user = json!({"id": 1, "username": "alice"});

    // Enabled but NOT verified: no Sudoku link anywhere.
    let links = vireon::subscriptions::build_links(&pool, &user).await.unwrap();
    assert!(!links.iter().any(|(p, _)| p == "sudoku"),
            "unverified sudoku leaked into subscription: {links:?}");
    let clash = vireon::subformats::clash_yaml(&vireon::subformats::parse_links(&links));
    assert!(!clash.contains("sudoku"), "unverified sudoku in clash:\n{clash}");

    // Admin verifies after a real phone test: link appears, carries
    // only the per-user split key, never master private/public.
    sqlx::query("UPDATE settings SET value='1' WHERE key='proto_sudoku_verified'")
        .execute(&pool).await.unwrap();
    let links = vireon::subscriptions::build_links(&pool, &user).await.unwrap();
    let link = links.iter().find(|(p, _)| p == "sudoku")
        .map(|(_, l)| l.clone()).expect("verified sudoku link missing");
    assert!(link.starts_with("sudoku://"), "{link}");
    vireon::protocols::validate_link("sudoku", &link).unwrap();
    assert!(!link.contains(&master_private));
    assert!(!link.contains(&master_public));

    // Clash (Mihomo) entry matches the sidecar parameters and also
    // carries no master key material.
    let clash = vireon::subformats::clash_yaml(&vireon::subformats::parse_links(&links));
    assert!(clash.contains("type: sudoku"), "{clash}");
    assert!(clash.contains(&split), "{clash}");
    assert!(clash.contains("httpmask:"), "{clash}");
    assert!(clash.contains("mode: \"ws\""), "{clash}");
    assert!(!clash.contains("http-mask"), "flat http-mask is not Mihomo format:\n{clash}");
    assert!(clash.contains("table-type: prefer_entropy"), "{clash}");
    assert!(!clash.contains(&master_private));
    assert!(!clash.contains(&master_public));

    // Sudoku is not a sing-box outbound here: excluded, not faked.
    // sing-box JSON (Hiddify/sing-box-extended) DOES carry sudoku.
    let singbox = vireon::subformats::singbox_json(&vireon::subformats::parse_links(&links)).to_string();
    assert!(singbox.contains("\"type\":\"sudoku\""), "{singbox}");
    assert!(singbox.contains(&split), "{singbox}");
    assert!(singbox.contains("\"http_mask\""), "{singbox}");
    assert!(!singbox.contains(&master_private));

    // Disabling the protocol again withholds the link.
    sqlx::query("UPDATE settings SET value='0' WHERE key='proto_sudoku_enabled'")
        .execute(&pool).await.unwrap();
    let links = vireon::subscriptions::build_links(&pool, &user).await.unwrap();
    assert!(!links.iter().any(|(p, _)| p == "sudoku"));

    pool.close().await;
    std::env::remove_var("VIREON_SECRET_FILE");
    let _ = std::fs::remove_dir_all(&dir);
}
