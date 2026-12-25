//! Hysteria2 gated re-add: backfill never overwrites, empty
//! legacy credentials are filled, new rows start disabled.
//! No proxy core is run.
#[tokio::test]
async fn hysteria2_backfill_never_overwrites() {
    let dir = std::env::temp_dir().join(format!(
        "vireon-hy2-test-{}-{}", std::process::id(), vireon::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = vireon::connect_db(&dir.join("test.db")).await.unwrap();
    for (id, name) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        sqlx::query("INSERT INTO users(id,username,created_at,updated_at) \
                     VALUES(?,?,0,0)")
            .bind(id).bind(name).execute(&pool).await.unwrap();
    }
    // alice: legacy row with a real credential, enabled.
    // carol: legacy row with empty credential, enabled.
    // bob: no row at all.
    sqlx::query("INSERT INTO user_protocols(user_id,protocol,credential,extra_json,enabled) \
                 VALUES(1,'hysteria2','keep-me','{}',1),(3,'hysteria2','','{}',1)")
        .execute(&pool).await.unwrap();

    let changed = vireon::protocols::ensure_hysteria2_backfill(&pool)
        .await.unwrap();
    assert_eq!(changed, 2, "bob created + carol filled");

    let rows: Vec<(i64, String, i64)> = sqlx::query_as(
        "SELECT user_id,credential,enabled FROM user_protocols \
         WHERE protocol='hysteria2' ORDER BY user_id")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].1, "keep-me", "existing credential overwritten");
    assert_eq!(rows[0].2, 1, "existing enabled flag changed");
    assert!(!rows[1].1.is_empty(), "bob credential missing");
    assert_eq!(rows[1].2, 0, "backfilled row must start disabled");
    assert!(!rows[2].1.is_empty(), "carol empty credential not filled");
    assert_eq!(rows[2].2, 1);

    // Idempotent: second run changes nothing.
    assert_eq!(vireon::protocols::ensure_hysteria2_backfill(&pool)
        .await.unwrap(), 0);
    let bob_cred: String = sqlx::query_scalar(
        "SELECT credential FROM user_protocols \
         WHERE user_id=2 AND protocol='hysteria2'")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(bob_cred, rows[1].1);

    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}
