//! Real AEAD encryption at rest (ChaCha20-Poly1305) — no fake crypto.
//!
//! Two uses:
//! * DB secrets: user protocol credentials (`user_protocols.credential`
//!   — WireGuard client private keys, trojan/shadowsocks/mtproto
//!   passwords, and vless/vmess UUIDs, which are the sole bearer
//!   credential for those protocols), the WireGuard server private key
//!   and telegram token and per-protocol obfs passwords (`settings`),
//!   and reality private keys (`inbounds.extra_json`). When a server
//!   key is configured the stored value is
//!   `enc:v1:<base64(nonce||ciphertext)>`; plaintext rows from older
//!   versions are encrypted in place on startup
//!   (`encrypt_existing_secrets`, idempotent), and already-encrypted
//!   rows are verified decryptable then — a wrong/missing key or a
//!   tampered ciphertext aborts startup with a clear error instead of
//!   silently serving broken configs or plaintext. Decryption happens
//!   only where the plaintext is needed (client links/subscription,
//!   core server config, telegram send).
//!   Key source, first match wins: `VIREON_SECRET_KEY` env, else the
//!   file named by `VIREON_SECRET_FILE` env (the CLI wires the config
//!   file's `secret_file` — installer-generated `/etc/vireon/secret.key`
//!   — into that env var, so installer deployments encrypt by
//!   default). The key should be 32 bytes as 64 hex chars or base64;
//!   any other non-empty value is hashed with SHA-256 (documented,
//!   weaker than a random 32-byte key). A configured-but-unreadable
//!   key file is a clear error, never a silent plaintext fallback.
//!   With no key configured at all, values are stored as before
//!   (plaintext in the DB, masked in the API) — the DB file
//!   permissions are then the only protection, see docs/SECURITY.md.
//!   Losing the key makes encrypted credentials unrecoverable; keep a
//!   copy of the key file separate from DB backups (backups never
//!   include it, and restoring an encrypted DB without its key is
//!   rejected before the live DB is replaced).
//! * Backups: when `VIREON_BACKUP_PASSPHRASE` is set, backup files are
//!   `VIREONENC1\n || salt(16) || nonce(12) || ciphertext`, key derived
//!   with Argon2id. Restoring/validating such a backup requires the same
//!   passphrase in the environment; a wrong/missing passphrase is a clear
//!   error, never a silent plaintext fallback.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, Key, KeyInit, Nonce};

pub const ENC_PREFIX: &str = "enc:v1:";
pub const BACKUP_MAGIC: &[u8] = b"VIREONENC1\n";

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

fn encrypt_with_key(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let nonce_bytes = crate::random_bytes(12);
    let ct = cipher(key)
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = nonce_bytes;
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_with_key(key: &[u8; 32], nonce_and_ct: &[u8]) -> Result<Vec<u8>, String> {
    if nonce_and_ct.len() < 12 + 16 {
        return Err("ciphertext too short".into());
    }
    cipher(key)
        .decrypt(Nonce::from_slice(&nonce_and_ct[..12]), &nonce_and_ct[12..])
        .map_err(|_| "decryption failed (wrong key/passphrase or corrupt data)".to_string())
}

/// Parse VIREON_SECRET_KEY: 64-hex or base64 32-byte key preferred;
/// otherwise SHA-256 of the value (passphrase mode).
pub fn secret_key_from(value: &str) -> Option<[u8; 32]> {
    let v = value.trim();
    if v.is_empty() { return None; }
    if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(v) {
            if let Ok(k) = <[u8; 32]>::try_from(bytes.as_slice()) { return Some(k); }
        }
    }
    if let Ok(bytes) = B64.decode(v) {
        if bytes.len() == 32 {
            if let Ok(k) = <[u8; 32]>::try_from(bytes.as_slice()) { return Some(k); }
        }
    }
    let digest = crate::sha256_hex(v.as_bytes());
    let bytes = hex::decode(digest).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Resolve the server key: `VIREON_SECRET_KEY` env first, else the
/// file named by `VIREON_SECRET_FILE`. `Ok(None)` = no key configured
/// (plaintext mode, as before). A configured key file that cannot be
/// read or is empty is an error — never a silent plaintext fallback.
pub fn secret_key() -> Result<Option<[u8; 32]>, String> {
    if let Ok(v) = std::env::var("VIREON_SECRET_KEY") {
        if let Some(k) = secret_key_from(&v) { return Ok(Some(k)); }
    }
    if let Ok(path) = std::env::var("VIREON_SECRET_FILE") {
        let path = path.trim();
        if !path.is_empty() {
            let content = std::fs::read_to_string(path).map_err(|e| format!(
                "cannot read secret key file {path} (VIREON_SECRET_FILE): {e}"))?;
            return secret_key_from(&content).map(Some).ok_or_else(|| format!(
                "secret key file {path} (VIREON_SECRET_FILE) is empty"));
        }
    }
    Ok(None)
}
pub fn secret_encryption_configured() -> bool {
    matches!(secret_key(), Ok(Some(_)))
}

/// Encrypt a secret for storage when a key is configured; plaintext
/// when no key is configured at all (empty stays empty so "not
/// configured" checks keep working, already-encrypted stays as-is).
/// A configured-but-broken key source is an error, not plaintext.
pub fn encrypt_secret(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() || plaintext.starts_with(ENC_PREFIX) {
        return Ok(plaintext.to_string());
    }
    match secret_key()? {
        Some(key) => encrypt_with_key(&key, plaintext.as_bytes())
            .map(|bytes| format!("{ENC_PREFIX}{}", B64.encode(bytes))),
        None => Ok(plaintext.to_string()),
    }
}

/// Decrypt a stored secret. Plaintext (pre-encryption rows / no-key
/// mode) passes through; `enc:v1:` values require the correct key
/// and fail loudly without it or when tampered (AEAD tag).
pub fn decrypt_secret(stored: &str) -> Result<String, String> {
    let Some(rest) = stored.strip_prefix(ENC_PREFIX) else {
        return Ok(stored.to_string());
    };
    let key = secret_key()?.ok_or_else(|| {
        "stored secret is encrypted but no server key is configured \
         (set VIREON_SECRET_KEY or VIREON_SECRET_FILE)".to_string()
    })?;
    let bytes = B64.decode(rest).map_err(|_| "stored secret is corrupt".to_string())?;
    let plain = decrypt_with_key(&key, &bytes).map_err(|_| {
        "stored secret cannot be decrypted (wrong server key or tampered data)".to_string()
    })?;
    String::from_utf8(plain).map_err(|_| "stored secret is not valid UTF-8".to_string())
}

/// Settings keys whose values are secrets. `proto_<p>_obfs_password`
/// is matched by suffix.
fn is_secret_setting(key: &str) -> bool {
    matches!(key, "telegram_token" | "wg_server_private" | "proto_mtproto_secret"
        | "proto_sudoku_master_private" | "proto_sudoku_controller_secret"
        | "proto_mtproto_direct_secret")
        || (key.starts_with("proto_") && key.ends_with("_obfs_password"))
}

/// Every stored secret value in the DB as (location, stored value),
/// for verification. Tables are probed first so old backups missing
/// newer tables still validate.
async fn stored_secrets(pool: &sqlx::SqlitePool)
    -> Result<Vec<(String, String)>, String>
{
    use sqlx::Row;
    let mut out = Vec::new();
    let has = |table: &'static str| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?")
            .bind(table).fetch_one(pool).await.unwrap_or(0) > 0
    };
    if has("user_protocols").await {
        let rows = sqlx::query(
            "SELECT user_id,protocol,credential FROM user_protocols")
            .fetch_all(pool).await.map_err(|e| e.to_string())?;
        for r in rows {
            out.push((format!("user_protocols user={} protocol={}",
                        r.get::<i64, _>("user_id"), r.get::<String, _>("protocol")),
                      r.get::<String, _>("credential")));
        }
    }
    if has("settings").await {
        let rows = sqlx::query("SELECT key,value FROM settings")
            .fetch_all(pool).await.map_err(|e| e.to_string())?;
        for r in rows {
            let key: String = r.get("key");
            if is_secret_setting(&key) {
                out.push((format!("settings {key}"), r.get::<String, _>("value")));
            }
        }
    }
    if has("sponsor_channels").await {
        let rows = sqlx::query(
            "SELECT id,secret_encrypted,adtag_encrypted FROM sponsor_channels")
            .fetch_all(pool).await.map_err(|e| e.to_string())?;
        for r in rows {
            out.push((format!("sponsor_channels id={} secret",
                        r.get::<i64, _>("id")),
                      r.get::<String, _>("secret_encrypted")));
            out.push((format!("sponsor_channels id={} adtag",
                        r.get::<i64, _>("id")),
                      r.get::<String, _>("adtag_encrypted")));
        }
    }
    if has("inbounds").await {
        let rows = sqlx::query("SELECT id,extra_json FROM inbounds")
            .fetch_all(pool).await.map_err(|e| e.to_string())?;
        for r in rows {
            let extra: serde_json::Value =
                serde_json::from_str(&r.get::<String, _>("extra_json"))
                    .unwrap_or(serde_json::json!({}));
            if let Some(v) = extra.get("reality_private_key").and_then(|v| v.as_str()) {
                out.push((format!("inbounds id={} reality_private_key",
                            r.get::<i64, _>("id")), v.to_string()));
            }
        }
    }
    Ok(out)
}

/// Verify every `enc:v1:` secret in the DB decrypts with the
/// configured key. Used before accepting a backup restore, so an
/// encrypted DB restored without its key is rejected while the live
/// DB is still untouched. Plaintext values need no key.
pub async fn verify_encrypted_secrets(pool: &sqlx::SqlitePool) -> Result<(), String> {
    for (loc, stored) in stored_secrets(pool).await? {
        if stored.starts_with(ENC_PREFIX) {
            decrypt_secret(&stored)
                .map_err(|e| format!("encrypted secret at {loc}: {e}"))?;
        }
    }
    Ok(())
}

/// Startup data migration (additive, idempotent): with a server key
/// configured, encrypt every plaintext secret row in place and verify
/// every already-encrypted row decrypts (wrong key / tamper = clear
/// startup error). Without a key, plaintext rows stay as before, but
/// encrypted rows are an error — never a silent plaintext fallback.
/// Returns how many rows were newly encrypted. When rows changed,
/// the DB file is rewritten (checkpoint + VACUUM) so the old
/// plaintext does not linger in WAL/freelist pages.
pub async fn encrypt_existing_secrets(pool: &sqlx::SqlitePool)
    -> Result<usize, String>
{
    use sqlx::Row;
    let key = secret_key()?;
    // Verify first: fail before touching anything on wrong/missing key.
    verify_encrypted_secrets(pool).await?;
    let Some(key) = key else {
        if stored_secrets(pool).await?.iter()
            .any(|(_, v)| !v.is_empty() && !v.starts_with(ENC_PREFIX)) {
            tracing::warn!(
                "no server key configured (VIREON_SECRET_KEY / \
                 VIREON_SECRET_FILE): protocol credentials and private \
                 keys are stored plaintext in the DB");
        }
        return Ok(0);
    };
    let enc = |plain: &str| -> Result<String, String> {
        encrypt_with_key(&key, plain.as_bytes())
            .map(|b| format!("{ENC_PREFIX}{}", B64.encode(b)))
    };
    let mut changed = 0usize;
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let rows = sqlx::query("SELECT id,credential FROM user_protocols")
        .fetch_all(&mut *tx).await.map_err(|e| e.to_string())?;
    for r in rows {
        let cred: String = r.get("credential");
        if !cred.is_empty() && !cred.starts_with(ENC_PREFIX) {
            sqlx::query("UPDATE user_protocols SET credential=? WHERE id=?")
                .bind(enc(&cred)?).bind(r.get::<i64, _>("id"))
                .execute(&mut *tx).await.map_err(|e| e.to_string())?;
            changed += 1;
        }
    }
    let rows = sqlx::query("SELECT key,value FROM settings")
        .fetch_all(&mut *tx).await.map_err(|e| e.to_string())?;
    for r in rows {
        let k: String = r.get("key");
        let v: String = r.get("value");
        if is_secret_setting(&k) && !v.is_empty() && !v.starts_with(ENC_PREFIX) {
            sqlx::query("UPDATE settings SET value=? WHERE key=?")
                .bind(enc(&v)?).bind(&k)
                .execute(&mut *tx).await.map_err(|e| e.to_string())?;
            changed += 1;
        }
    }
    let rows = sqlx::query("SELECT id,extra_json FROM inbounds")
        .fetch_all(&mut *tx).await.map_err(|e| e.to_string())?;
    for r in rows {
        let mut extra: serde_json::Value =
            serde_json::from_str(&r.get::<String, _>("extra_json"))
                .unwrap_or(serde_json::json!({}));
        let plain = extra.get("reality_private_key")
            .and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !plain.is_empty() && !plain.starts_with(ENC_PREFIX) {
            extra["reality_private_key"] = serde_json::json!(enc(&plain)?);
            sqlx::query("UPDATE inbounds SET extra_json=? WHERE id=?")
                .bind(extra.to_string()).bind(r.get::<i64, _>("id"))
                .execute(&mut *tx).await.map_err(|e| e.to_string())?;
            changed += 1;
        }
    }
    let has_sponsor: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' \
         AND name='sponsor_channels'")
        .fetch_one(&mut *tx).await.map_err(|e| e.to_string())?;
    if has_sponsor > 0 {
        let rows = sqlx::query(
            "SELECT id,secret_encrypted,adtag_encrypted FROM sponsor_channels")
            .fetch_all(&mut *tx).await.map_err(|e| e.to_string())?;
        for r in rows {
            let id: i64 = r.get("id");
            for col in ["secret_encrypted", "adtag_encrypted"] {
                let v: String = r.get(col);
                if !v.is_empty() && !v.starts_with(ENC_PREFIX) {
                    sqlx::query(&format!(
                        "UPDATE sponsor_channels SET {col}=? WHERE id=?"))
                        .bind(enc(&v)?).bind(id)
                        .execute(&mut *tx).await.map_err(|e| e.to_string())?;
                    changed += 1;
                }
            }
        }
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    if changed > 0 {
        tracing::info!("encrypted {changed} plaintext secret row(s) at rest");
        // Purge pre-encryption plaintext from WAL/freelist pages.
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(pool).await;
        sqlx::query("VACUUM").execute(pool).await
            .map_err(|e| format!("post-encryption VACUUM failed: {e}"))?;
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(pool).await;
    }
    Ok(changed)
}

pub fn backup_passphrase() -> Option<String> {
    std::env::var("VIREON_BACKUP_PASSPHRASE").ok().filter(|v| !v.is_empty())
}
pub fn backup_encryption_configured() -> bool { backup_passphrase().is_some() }

fn derive_backup_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("backup key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypt backup bytes with an explicit passphrase (testable core).
pub fn encrypt_backup_bytes_with(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let salt = crate::random_bytes(16);
    let key = derive_backup_key(passphrase, &salt)?;
    let body = encrypt_with_key(&key, plaintext)?;
    let mut out = BACKUP_MAGIC.to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decrypt_backup_bytes_with(passphrase: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let rest = data.strip_prefix(BACKUP_MAGIC)
        .ok_or_else(|| "not an encrypted vireon backup".to_string())?;
    if rest.len() < 16 + 12 + 16 {
        return Err("encrypted backup is truncated".into());
    }
    let key = derive_backup_key(passphrase, &rest[..16])?;
    decrypt_with_key(&key, &rest[16..])
}

pub fn is_encrypted_backup(data: &[u8]) -> bool { data.starts_with(BACKUP_MAGIC) }

/// Encrypt backup bytes iff VIREON_BACKUP_PASSPHRASE is set.
pub fn maybe_encrypt_backup(plaintext: &[u8]) -> Result<(Vec<u8>, bool), String> {
    match backup_passphrase() {
        Some(p) => Ok((encrypt_backup_bytes_with(&p, plaintext)?, true)),
        None => Ok((plaintext.to_vec(), false)),
    }
}

/// Decrypt backup bytes iff they carry the encrypted-backup magic;
/// plaintext passes through. Encrypted input without the passphrase
/// env var is a clear error.
pub fn maybe_decrypt_backup(data: &[u8]) -> Result<(Vec<u8>, bool), String> {
    if !is_encrypted_backup(data) {
        return Ok((data.to_vec(), false));
    }
    let p = backup_passphrase().ok_or_else(|| {
        "backup is encrypted; set VIREON_BACKUP_PASSPHRASE to restore/validate it".to_string()
    })?;
    Ok((decrypt_backup_bytes_with(&p, data)?, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_aead_roundtrip_and_wrong_passphrase() {
        let data = b"sqlite-bytes-here".repeat(100);
        let enc = encrypt_backup_bytes_with("correct horse", &data).unwrap();
        assert!(is_encrypted_backup(&enc));
        assert!(!enc.windows(6).any(|w| w == b"sqlite"));
        assert_eq!(decrypt_backup_bytes_with("correct horse", &enc).unwrap(), data);
        assert!(decrypt_backup_bytes_with("wrong", &enc).is_err());
        // Tampering is caught by the AEAD tag.
        let mut bad = enc.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(decrypt_backup_bytes_with("correct horse", &bad).is_err());
    }

    #[test]
    fn secret_key_parsing() {
        let hex_key = "ab".repeat(32);
        assert_eq!(secret_key_from(&hex_key), Some([0xab; 32]));
        let b64_key = B64.encode([7u8; 32]);
        assert_eq!(secret_key_from(&b64_key), Some([7u8; 32]));
        // Passphrase mode is deterministic but different from raw bytes.
        assert_eq!(secret_key_from("hunter2"), secret_key_from("hunter2"));
        assert_eq!(secret_key_from(""), None);
        assert_eq!(secret_key_from("   "), None);
    }

    #[test]
    fn secret_env_roundtrip() {
        // Only lib test touching VIREON_SECRET_KEY / VIREON_SECRET_FILE.
        std::env::set_var("VIREON_SECRET_KEY", "cd".repeat(32));
        let stored = encrypt_secret("123456:telegram-token").unwrap();
        assert!(stored.starts_with(ENC_PREFIX), "{stored}");
        assert!(!stored.contains("telegram-token"));
        assert_eq!(decrypt_secret(&stored).unwrap(), "123456:telegram-token");
        // Wrong key: clear error, no plaintext fallback.
        std::env::set_var("VIREON_SECRET_KEY", "ef".repeat(32));
        assert!(decrypt_secret(&stored).is_err(), "wrong key must fail");
        // Tampered ciphertext: AEAD tag catches it.
        std::env::set_var("VIREON_SECRET_KEY", "cd".repeat(32));
        let mut bad = stored.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'A' { 'B' } else { 'A' });
        assert!(decrypt_secret(&bad).is_err(), "tamper must be detected");
        std::env::remove_var("VIREON_SECRET_KEY");
        assert!(decrypt_secret(&stored).is_err(), "key required to decrypt");
        assert_eq!(encrypt_secret("plain").unwrap(), "plain",
            "no key configured = stored as before");
        // Key file source (installer secret.key shape: 64 hex + newline).
        let dir = std::env::temp_dir()
            .join(format!("vireon-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("secret.key");
        std::fs::write(&key_file, format!("{}\n", "cd".repeat(32))).unwrap();
        std::env::set_var("VIREON_SECRET_FILE", &key_file);
        assert_eq!(decrypt_secret(&stored).unwrap(), "123456:telegram-token",
            "key file decrypts what the same env key encrypted");
        // Configured but unreadable key file: error, never plaintext.
        std::env::set_var("VIREON_SECRET_FILE", dir.join("missing.key"));
        assert!(encrypt_secret("plain").is_err());
        assert!(decrypt_secret(&stored).is_err());
        std::env::remove_var("VIREON_SECRET_FILE");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_encrypt_decrypt_with_explicit_key() {
        // Exercise the AEAD core directly (env-independent).
        let key = [3u8; 32];
        let bytes = encrypt_with_key(&key, b"123456:token").unwrap();
        assert_eq!(decrypt_with_key(&key, &bytes).unwrap(), b"123456:token");
        assert!(decrypt_with_key(&[4u8; 32], &bytes).is_err());
        // Plaintext stored values pass through decrypt_secret unchanged.
        assert_eq!(decrypt_secret("plain").unwrap(), "plain");
        assert_eq!(decrypt_secret("").unwrap(), "");
    }
}
