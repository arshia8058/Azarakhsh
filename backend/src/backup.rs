//! Backup: checkpoint + copy DB, write manifest (sha256/size), validate
//! (hash + SQLite integrity_check), restore atomically (temp copy + rename,
//! pool reopened). History kept in the `backups` table + files on disk.
use crate::{audit, auth::AdminCtx, config::Config, connect_db, now, sha256_hex, telegram,
            ApiError, ApiResult, AppState};
use axum::{extract::{Path, State}, http::header, response::{IntoResponse, Response}, Extension, Json};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::path::{Path as FsPath, PathBuf};

pub fn manifest_path(backup_file: &FsPath) -> PathBuf {
    backup_file.with_extension("manifest.json")
}

pub fn new_backup_filename() -> String {
    if crate::secrets::backup_encryption_configured() {
        format!("azarakhsh-backup-{}-{}.db.enc", now(), crate::random_hex(3))
    } else {
        format!("azarakhsh-backup-{}-{}.db", now(), crate::random_hex(3))
    }
}

pub async fn create_backup(pool: &SqlitePool, db_path: &FsPath, backup_dir: &FsPath)
    -> ApiResult<(String, i64, String)>
{
    create_backup_named(pool, db_path, backup_dir, &new_backup_filename()).await
}

pub async fn create_backup_named(pool: &SqlitePool, db_path: &FsPath, backup_dir: &FsPath,
                                 filename: &str)
    -> ApiResult<(String, i64, String)>
{
    std::fs::create_dir_all(backup_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    // Flush WAL into the main file so a plain copy is consistent.
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(pool).await;
    let filename = filename.to_string();
    let dest = backup_dir.join(&filename);
    let db_bytes = std::fs::read(db_path)
        .map_err(|e| ApiError::internal(format!("backup read: {e}")))?;
    // Stage 6: real AEAD encryption when VIREON_BACKUP_PASSPHRASE is set;
    // plaintext + sha256 integrity manifest otherwise (never fake crypto).
    let (bytes, encrypted) = crate::secrets::maybe_encrypt_backup(&db_bytes)
        .map_err(ApiError::internal)?;
    std::fs::write(&dest, &bytes).map_err(|e| ApiError::internal(format!("backup write: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
    }
    let sha = sha256_hex(&bytes);
    let manifest = json!({"app": "vireon", "version": 1, "filename": filename,
        "created_at": now(), "size_bytes": bytes.len(), "sha256": sha,
        "db_sha256": sha256_hex(&db_bytes), "encrypted": encrypted});
    std::fs::write(manifest_path(&dest), manifest.to_string())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((filename, bytes.len() as i64, sha))
}

/// Validate a backup file (raw .db or .tar.gz bundle): manifest hash +
/// integrity_check + required tables present. Returns manifest JSON.
pub async fn validate_backup_file(file: &FsPath) -> ApiResult<Value> {
    if !file.exists() { return Err(ApiError::not_found("backup file missing")); }
    let head = std::fs::read(file).map_err(|e| ApiError::internal(e.to_string()))?;
    if crate::secrets::is_encrypted_backup(&head) {
        // Manifest (when present) hashes the encrypted file bytes.
        let mp = manifest_path(file);
        let mut manifest = json!({"filename": file.file_name().unwrap_or_default().to_string_lossy(),
            "size_bytes": head.len(), "sha256": sha256_hex(&head), "encrypted": true});
        if mp.exists() {
            let text = std::fs::read_to_string(&mp).map_err(|e| ApiError::internal(e.to_string()))?;
            let m: Value = serde_json::from_str(&text).map_err(|_| ApiError::bad("bad manifest"))?;
            if m["sha256"].as_str() != Some(sha256_hex(&head).as_str()) {
                return Err(ApiError::bad("backup hash mismatch (corrupt or tampered)"));
            }
            manifest = m;
        }
        let (db_bytes, _) = extract_db(file)?;
        let dir = file.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
        validate_db_bytes(&db_bytes, &dir).await?;
        return Ok(manifest);
    }
    if is_bundle_file(file) {
        let (db_bytes, manifest) = extract_db(file)?;
        let dir = file.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
        validate_db_bytes(&db_bytes, &dir).await?;
        return Ok(manifest);
    }
    validate_raw_db_file(file).await
}

async fn validate_raw_db_file(file: &FsPath) -> ApiResult<Value> {
    if !file.exists() { return Err(ApiError::not_found("backup file missing")); }
    let bytes = std::fs::read(file).map_err(|e| ApiError::internal(e.to_string()))?;
    let sha = sha256_hex(&bytes);
    let mut manifest = json!({"filename": file.file_name().unwrap_or_default().to_string_lossy(),
        "size_bytes": bytes.len(), "sha256": sha});
    let mp = manifest_path(file);
    if mp.exists() {
        let text = std::fs::read_to_string(&mp).map_err(|e| ApiError::internal(e.to_string()))?;
        let m: Value = serde_json::from_str(&text).map_err(|_| ApiError::bad("bad manifest"))?;
        if m["sha256"].as_str() != Some(sha.as_str()) {
            return Err(ApiError::bad("backup hash mismatch (corrupt or tampered)"));
        }
        manifest = m;
    }
    // Open read-only-ish via a temp pool and run integrity_check.
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(file).read_only(true).create_if_missing(false);
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1)
        .connect_with(opts).await.map_err(|e| ApiError::bad(format!("cannot open backup: {e}")))?;
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool).await.map_err(|e| ApiError::bad(e.to_string()))?;
    if integrity != "ok" {
        pool.close().await;
        return Err(ApiError::bad(format!("integrity_check failed: {integrity}")));
    }
    for table in ["admins", "users", "settings"] {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?")
            .bind(table).fetch_one(&pool).await.unwrap_or(0);
        if n == 0 { pool.close().await; return Err(ApiError::bad(format!("backup missing table {table}"))); }
    }
    // Encrypted-at-rest secrets must decrypt with the configured
    // server key; reject here, before any live DB is replaced, so
    // restoring an encrypted backup without its key fails cleanly
    // instead of bricking the panel on next startup.
    if let Err(e) = crate::secrets::verify_encrypted_secrets(&pool).await {
        pool.close().await;
        return Err(ApiError::bad(format!(
            "backup secrets cannot be decrypted with the configured              server key (restore the matching secret key file first): {e}")));
    }
    pool.close().await;
    Ok(manifest)
}

/// Atomically replace the live DB with a validated backup (raw .db or
/// .tar.gz bundle) and reopen the pool.
pub async fn restore_backup(state: &AppState, file: &FsPath) -> ApiResult<()> {
    let (db_bytes, _manifest) = extract_db(file)?;
    validate_db_bytes(&db_bytes, &state.backup_dir).await?;
    // Stage next to the live DB, then rename over it (atomic on same fs).
    let staged = state.db_path.with_extension("restore-tmp");
    std::fs::write(&staged, &db_bytes).map_err(|e| ApiError::internal(e.to_string()))?;
    {
        let mut guard = state.pool.write().await;
        guard.close().await;
        for suffix in ["-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{}", state.db_path.display(), suffix));
            let _ = std::fs::remove_file(p);
        }
        std::fs::rename(&staged, &state.db_path)
            .map_err(|e| ApiError::internal(format!("restore rename: {e}")))?;
        *guard = connect_db(&state.db_path).await
            .map_err(|e| ApiError::internal(format!("reopen after restore: {e}")))?;
    }
    Ok(())
}

fn row_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    let id: i64 = r.get("id");
    let filename: String = r.get("filename");
    let size: i64 = r.get("size_bytes");
    json!({"id": id, "filename": filename, "name": filename,
        "size_bytes": size, "sha256": r.get::<String,_>("sha256"),
        "note": r.get::<String,_>("note"), "created_at": r.get::<i64,_>("created_at"),
        "kind": r.try_get::<String,_>("kind").unwrap_or_else(|_| "manual".into()),
        "encrypted": r.try_get::<i64,_>("encrypted").unwrap_or(0) != 0,
        "status": if size > 0 { "ok" } else { "pending" },
        "download_url": format!("/api/backups/{id}/download")})
}

pub async fn create(State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    // Insert the history row BEFORE copying so the backup contains its own
    // record (otherwise restoring it would erase the backup history).
    let filename = new_backup_filename();
    let created_at = now();
    let id = sqlx::query("INSERT INTO backups(filename,created_at,kind) VALUES(?,?,'manual')")
        .bind(&filename).bind(created_at).execute(&pool).await?.last_insert_rowid();
    let (filename, size, sha) =
        create_backup_named(&pool, &state.db_path, &state.backup_dir, &filename).await?;
    let encrypted = crate::secrets::backup_encryption_configured();
    sqlx::query("UPDATE backups SET size_bytes=?,sha256=?,encrypted=? WHERE id=?")
        .bind(size).bind(&sha).bind(encrypted as i64).bind(id).execute(&pool).await?;
    audit::log(&pool, Some(ctx.admin_id), "backup.create", &filename, "").await;
    telegram::notify(&state, format!("💾 بکاپ ساخته شد: {filename}")).await;
    Ok(Json(json!({"id": id, "filename": filename, "name": filename,
        "size_bytes": size, "sha256": sha, "created_at": created_at, "status": "ok",
        "kind": "manual", "encrypted": encrypted,
        "download_url": format!("/api/backups/{id}/download")})))
}

pub async fn list(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    let rows = sqlx::query("SELECT * FROM backups ORDER BY id DESC LIMIT 100")
        .fetch_all(&pool).await?;
    Ok(Json(json!({"items": rows.iter().map(row_json).collect::<Vec<_>>()})))
}

async fn backup_file(state: &AppState, id: i64) -> ApiResult<(PathBuf, String)> {
    let pool = state.pool().await;
    let filename: String = sqlx::query_scalar("SELECT filename FROM backups WHERE id=?")
        .bind(id).fetch_optional(&pool).await?
        .ok_or_else(|| ApiError::not_found("backup not found"))?;
    // Filename comes from our own creation path; still refuse traversal.
    if filename.contains('/') || filename.contains("..") {
        return Err(ApiError::bad("invalid backup filename"));
    }
    Ok((state.backup_dir.join(&filename), filename))
}

pub async fn validate(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let (file, _) = backup_file(&state, id).await?;
    let manifest = validate_backup_file(&file).await?;
    Ok(Json(json!({"valid": true, "manifest": manifest})))
}

pub async fn restore(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let (file, filename) = backup_file(&state, id).await?;
    // Safety snapshot of current DB before replacing it.
    let pool = state.pool().await;
    let _ = create_backup(&pool, &state.db_path, &state.backup_dir).await;
    restore_backup(&state, &file).await?;
    let pool = state.pool().await;
    // Ensure the restored backup itself is present in history.
    let file_bytes = std::fs::read(&file).unwrap_or_default();
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backups WHERE filename=?")
        .bind(&filename).fetch_one(&pool).await.unwrap_or(0);
    if exists == 0 {
        let _ = sqlx::query("INSERT INTO backups(filename,size_bytes,sha256,created_at) VALUES(?,?,?,?)")
            .bind(&filename)
            .bind(file_bytes.len() as i64)
            .bind(sha256_hex(&file_bytes))
            .bind(now()).execute(&pool).await;
    } else {
        // The row inside the restored DB may predate size/sha being filled in.
        let _ = sqlx::query("UPDATE backups SET size_bytes=?,sha256=? WHERE filename=?")
            .bind(file_bytes.len() as i64).bind(sha256_hex(&file_bytes))
            .bind(&filename).execute(&pool).await;
    }
    audit::log(&pool, Some(ctx.admin_id), "backup.restore", &filename, "").await;
    telegram::notify(&state, format!("♻️ بکاپ بازیابی شد: {filename}")).await;
    Ok(Json(json!({"ok": true, "restored": filename})))
}

pub async fn download(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Response> {
    let (file, filename) = backup_file(&state, id).await?;
    let bytes = std::fs::read(&file).map_err(|_| ApiError::not_found("backup file missing"))?;
    let mut resp = bytes.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, "application/octet-stream".parse().unwrap());
    resp.headers_mut().insert(header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{filename}\"").parse().unwrap());
    Ok(resp)
}

pub async fn delete(
    State(state): State<AppState>, Extension(ctx): Extension<AdminCtx>, Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let (file, filename) = backup_file(&state, id).await?;
    let pool = state.pool().await;
    sqlx::query("DELETE FROM backups WHERE id=?").bind(id).execute(&pool).await?;
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_file(manifest_path(&file));
    audit::log(&pool, Some(ctx.admin_id), "backup.delete", &filename, "").await;
    Ok(Json(json!({"ok": true})))
}

/// Retention pruning for scheduled backups: keep the newest
/// `retention` scheduled backups (at least 1 — the last scheduled
/// backup is never deleted), remove older scheduled rows + files.
/// Manual/CLI backups are never pruned by the scheduler.
pub async fn prune_scheduled_backups(pool: &SqlitePool, backup_dir: &FsPath,
                                     retention: i64) -> ApiResult<i64> {
    let keep = retention.max(1);
    let rows = sqlx::query(
        "SELECT id,filename FROM backups WHERE kind='scheduled'          ORDER BY created_at DESC, id DESC")
        .fetch_all(pool).await?;
    let mut pruned = 0i64;
    for r in rows.iter().skip(keep as usize) {
        let filename: String = r.get("filename");
        if filename.contains('/') || filename.contains("..") { continue; }
        let file = backup_dir.join(&filename);
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_file(manifest_path(&file));
        sqlx::query("DELETE FROM backups WHERE id=?")
            .bind(r.get::<i64, _>("id")).execute(pool).await?;
        pruned += 1;
    }
    Ok(pruned)
}

// ---------- CLI backup bundle: tar.gz (manifest.json + vireon.db + config.toml) ----------
// Written by hand (ustar + stored-block gzip) to avoid new dependencies.
// The gzip output is a valid .gz (readable by `tar -xzf`); the reader only
// accepts stored DEFLATE blocks, i.e. bundles this binary produced, plus
// plain tar and raw .db files. A re-compressed bundle is rejected with a
// clear error instead of being silently misread.

pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for b in data {
        crc = table[((crc ^ *b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

fn tar_header(name: &str, size: usize, mtime: i64) -> Result<[u8; 512], String> {
    if name.len() > 100 { return Err(format!("tar entry name too long: {name}")); }
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    let put = |h: &mut [u8; 512], off: usize, s: &str| {
        h[off..off + s.len()].copy_from_slice(s.as_bytes());
    };
    put(&mut h, 100, "0000600\0"); // mode
    put(&mut h, 108, "0000000\0"); // uid
    put(&mut h, 116, "0000000\0"); // gid
    put(&mut h, 124, &format!("{size:011o} "));
    put(&mut h, 136, &format!("{:011o} ", mtime.max(0)));
    for b in &mut h[148..156] { *b = b' '; } // checksum field = spaces while summing
    h[156] = b'0'; // regular file
    put(&mut h, 257, "ustar\0");
    put(&mut h, 263, "00");
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    put(&mut h, 148, &format!("{sum:06o}\0 "));
    Ok(h)
}

pub fn tar_bytes(entries: &[(String, Vec<u8>)], mtime: i64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (name, data) in entries {
        out.extend_from_slice(&tar_header(name, data.len(), mtime)?);
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.resize(out.len() + pad, 0);
    }
    out.resize(out.len() + 1024, 0); // two zero blocks = end of archive
    Ok(out)
}

pub fn untar(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = vec![];
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let header = &data[off..off + 512];
        if header.iter().all(|b| *b == 0) { break; }
        let name = String::from_utf8_lossy(&header[..100])
            .trim_end_matches('\0').to_string();
        let stored_sum = String::from_utf8_lossy(&header[148..156])
            .trim_matches(|c| c == '\0' || c == ' ').to_string();
        let computed: u32 = header.iter().enumerate()
            .map(|(i, b)| if (148..156).contains(&i) { b' ' as u32 } else { *b as u32 }).sum();
        if u32::from_str_radix(&stored_sum, 8).ok() != Some(computed) {
            return Err(format!("tar checksum mismatch for entry {name}"));
        }
        let size_str = String::from_utf8_lossy(&header[124..136])
            .trim_matches(|c| c == '\0' || c == ' ').to_string();
        let size = usize::from_str_radix(&size_str, 8)
            .map_err(|_| format!("bad tar size for entry {name}"))?;
        let start = off + 512;
        let end = start.checked_add(size).filter(|e| *e <= data.len())
            .ok_or_else(|| format!("tar entry {name} is truncated"))?;
        if matches!(header[156], b'0' | 0) && !name.is_empty() {
            entries.push((name, data[start..end].to_vec()));
        }
        off = start + size.div_ceil(512) * 512;
    }
    if entries.is_empty() { return Err("tar archive has no file entries".into()); }
    Ok(entries)
}

pub fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        for (i, chunk) in data.chunks(65_535).enumerate() {
            let last = (i + 1) * 65_535 >= data.len();
            out.push(if last { 0x01 } else { 0x00 }); // BFINAL + BTYPE=00, byte-aligned
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

pub fn gunzip_stored(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 0x08 {
        return Err("not a gzip file".into());
    }
    let flg = data[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 { // FEXTRA
        if pos + 2 > data.len() { return Err("truncated gzip header".into()); }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    for flag in [0x08u8, 0x10] { // FNAME, FCOMMENT: NUL-terminated
        if flg & flag != 0 {
            while pos < data.len() && data[pos] != 0 { pos += 1; }
            pos += 1;
        }
    }
    if flg & 0x02 != 0 { pos += 2; } // FHCRC
    if pos > data.len() { return Err("truncated gzip header".into()); }

    // DEFLATE stored blocks only (what gzip_stored writes).
    let mut out = Vec::new();
    let mut bit_pos = pos * 8;
    let get_bit = |data: &[u8], bit_pos: &mut usize| -> Result<u32, String> {
        let byte = data.get(*bit_pos / 8).ok_or("truncated deflate stream")?;
        let bit = (byte >> (*bit_pos % 8)) & 1;
        *bit_pos += 1;
        Ok(bit as u32)
    };
    loop {
        let bfinal = get_bit(data, &mut bit_pos)?;
        let btype = get_bit(data, &mut bit_pos)? | (get_bit(data, &mut bit_pos)? << 1);
        if btype != 0 {
            return Err("unsupported gzip compression (only bundles written by \
                        vireon itself can be restored directly; extract the \
                        .db from the archive and restore that instead)".into());
        }
        bit_pos = bit_pos.div_ceil(8) * 8; // stored blocks are byte-aligned
        let start = bit_pos / 8;
        if start + 4 > data.len() { return Err("truncated deflate stored block".into()); }
        let len = u16::from_le_bytes([data[start], data[start + 1]]) as usize;
        let nlen = u16::from_le_bytes([data[start + 2], data[start + 3]]);
        if nlen != !(len as u16) { return Err("corrupt deflate stored block".into()); }
        let data_start = start + 4;
        let data_end = data_start + len;
        if data_end > data.len() { return Err("truncated deflate stored block".into()); }
        out.extend_from_slice(&data[data_start..data_end]);
        bit_pos = data_end * 8;
        if bfinal == 1 { break; }
    }
    let trailer = bit_pos / 8;
    if trailer + 8 <= data.len() {
        let crc = u32::from_le_bytes(data[trailer..trailer + 4].try_into().unwrap());
        let isize = u32::from_le_bytes(data[trailer + 4..trailer + 8].try_into().unwrap());
        if crc != crc32(&out) || isize != out.len() as u32 {
            return Err("gzip CRC/size mismatch (corrupt backup)".into());
        }
    }
    Ok(out)
}

fn is_gzip(bytes: &[u8]) -> bool { bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b }
fn is_tar(bytes: &[u8]) -> bool { bytes.len() > 262 && &bytes[257..262] == b"ustar" }
fn is_bundle_file(file: &FsPath) -> bool {
    let mut buf = [0u8; 512];
    use std::io::Read;
    match std::fs::File::open(file).and_then(|mut f| f.read(&mut buf)) {
        Ok(n) => is_gzip(&buf[..n]) || is_tar(&buf[..n]),
        Err(_) => false,
    }
}

/// Extract (db_bytes, manifest) from a raw .db, plain .tar, or .tar.gz
/// bundle. Manifest sha256 (when present) is verified against the DB bytes.
pub fn extract_db(file: &FsPath) -> ApiResult<(Vec<u8>, Value)> {
    if !file.exists() { return Err(ApiError::not_found("backup file missing")); }
    let raw = std::fs::read(file).map_err(|e| ApiError::internal(e.to_string()))?;
    let (bytes, was_encrypted) = crate::secrets::maybe_decrypt_backup(&raw)
        .map_err(ApiError::bad)?;
    if is_gzip(&bytes) || is_tar(&bytes) {
        let tar = if is_gzip(&bytes) {
            gunzip_stored(&bytes).map_err(ApiError::bad)?
        } else { bytes };
        let entries = untar(&tar).map_err(ApiError::bad)?;
        let manifest = entries.iter().find(|(n, _)| n == "manifest.json")
            .and_then(|(_, d)| serde_json::from_slice::<Value>(d).ok())
            .unwrap_or_else(|| json!({}));
        let db = entries.iter().find(|(n, _)| n == "vireon.db")
            .or_else(|| entries.iter().find(|(n, _)| n.ends_with(".db")))
            .ok_or_else(|| ApiError::bad("backup bundle contains no database file"))?;
        let sha = sha256_hex(&db.1);
        if let Some(expected) = manifest["sha256"].as_str() {
            if expected != sha {
                return Err(ApiError::bad("backup hash mismatch (corrupt or tampered)"));
            }
        }
        let mut manifest = manifest;
        if manifest.get("sha256").is_none() { manifest["sha256"] = json!(sha); }
        if manifest.get("size_bytes").is_none() { manifest["size_bytes"] = json!(db.1.len()); }
        return Ok((db.1.clone(), manifest));
    }
    // Raw .db: manifest from the sidecar when present.
    let sha = sha256_hex(&bytes);
    let mp = manifest_path(file);
    let manifest = if mp.exists() {
        let text = std::fs::read_to_string(&mp).map_err(|e| ApiError::internal(e.to_string()))?;
        let m: Value = serde_json::from_str(&text).map_err(|_| ApiError::bad("bad manifest"))?;
        if was_encrypted {
            if let Some(db_sha) = m["db_sha256"].as_str() {
                if db_sha != sha {
                    return Err(ApiError::bad("backup hash mismatch (corrupt or tampered)"));
                }
            }
        } else if m["sha256"].as_str() != Some(sha.as_str()) {
            return Err(ApiError::bad("backup hash mismatch (corrupt or tampered)"));
        }
        m
    } else {
        json!({"filename": file.file_name().unwrap_or_default().to_string_lossy(),
               "size_bytes": bytes.len(), "sha256": sha, "encrypted": was_encrypted})
    };
    Ok((bytes, manifest))
}

/// Integrity-check DB bytes via a temp file in `dir`.
pub async fn validate_db_bytes(bytes: &[u8], dir: &FsPath) -> ApiResult<()> {
    std::fs::create_dir_all(dir).map_err(|e| ApiError::internal(e.to_string()))?;
    let tmp = dir.join(format!(".vireon-validate-{}.db", crate::random_hex(6)));
    std::fs::write(&tmp, bytes).map_err(|e| ApiError::internal(e.to_string()))?;
    let result = validate_raw_db_file(&tmp).await.map(|_| ());
    let _ = std::fs::remove_file(&tmp);
    result
}

fn write_atomic(path: &FsPath, bytes: &[u8]) -> ApiResult<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent).map_err(|e| ApiError::internal(e.to_string()))?;
    let tmp = parent.join(format!(".vireon-tmp-{}", crate::random_hex(6)));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp).map_err(|e| ApiError::internal(e.to_string()))?;
        f.write_all(bytes).map_err(|e| ApiError::internal(e.to_string()))?;
        f.sync_all().map_err(|e| ApiError::internal(e.to_string()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        ApiError::internal(format!("write {}: {e}", path.display()))
    })
}

fn same_dir(a: &FsPath, b: &FsPath) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// CLI `backup --output FILE`: validated tar.gz bundle of DB + config
/// (config.toml included for reference; the secret file is never included).
/// When the output lands in the configured backup dir, a history row is
/// recorded so the panel lists it too.
pub async fn cli_backup(cfg: &Config, output: &FsPath) -> ApiResult<PathBuf> {
    if !cfg.db_path.exists() {
        return Err(ApiError::bad(format!("database not found: {}", cfg.db_path.display())));
    }
    std::fs::create_dir_all(&cfg.backup_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| ApiError::internal(e.to_string()))?;
    }
    let pool = connect_db(&cfg.db_path).await
        .map_err(|e| ApiError::internal(format!("open database: {e}")))?;
    let filename = output.file_name().unwrap_or_default().to_string_lossy().to_string();
    let in_backup_dir = output.parent()
        .map(|p| same_dir(p, &cfg.backup_dir)).unwrap_or(false);
    // History row first so the bundle contains its own record.
    let row_id = if in_backup_dir {
        sqlx::query("INSERT INTO backups(filename,created_at) VALUES(?,?)")
            .bind(&filename).bind(now()).execute(&pool).await
            .map(|r| r.last_insert_rowid()).ok()
    } else { None };

    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&pool).await;
    let db_bytes = std::fs::read(&cfg.db_path)
        .map_err(|e| ApiError::internal(format!("read database: {e}")))?;
    validate_db_bytes(&db_bytes, &cfg.backup_dir).await?;
    let config_bytes = cfg.config_path.as_ref()
        .filter(|p| p.is_file())
        .and_then(|p| std::fs::read(p).ok());
    let manifest = json!({
        "app": "vireon", "version": 1, "filename": "vireon.db",
        "created_at": now(), "size_bytes": db_bytes.len(),
        "sha256": sha256_hex(&db_bytes),
        "includes_config": config_bytes.is_some(),
    });
    let mut entries = vec![
        ("manifest.json".to_string(), manifest.to_string().into_bytes()),
        ("vireon.db".to_string(), db_bytes),
    ];
    if let Some(cb) = config_bytes {
        entries.push(("config.toml".to_string(), cb));
    }
    let bundle_plain = gzip_stored(&tar_bytes(&entries, now()).map_err(ApiError::internal)?);
    let (bundle, bundle_encrypted) = crate::secrets::maybe_encrypt_backup(&bundle_plain)
        .map_err(ApiError::internal)?;
    write_atomic(output, &bundle)?;
    // Read back and verify hash + structure before declaring success.
    let (check_bytes, _) = extract_db(output)?;
    validate_db_bytes(&check_bytes, &cfg.backup_dir).await?;

    if let Some(id) = row_id {
        let _ = sqlx::query("UPDATE backups SET size_bytes=?,sha256=?,encrypted=? WHERE id=?")
            .bind(bundle.len() as i64).bind(sha256_hex(&bundle))
            .bind(bundle_encrypted as i64).bind(id)
            .execute(&pool).await;
    }
    audit::log(&pool, None, "backup.create", &filename, "cli").await;
    pool.close().await;
    Ok(output.to_path_buf())
}

/// CLI `restore --input FILE`: validate first, snapshot the current DB into
/// the backup dir, then atomically replace it and run migrations.
/// A bundled config.toml is NOT applied (the installer owns
/// /etc/vireon/config.toml and the service user cannot rewrite it);
/// it is carried in the bundle for reference/manual recovery.
pub async fn cli_restore(cfg: &Config, input: &FsPath) -> ApiResult<()> {
    let (db_bytes, _manifest) = extract_db(input)?;
    std::fs::create_dir_all(&cfg.backup_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    if let Some(parent) = cfg.db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| ApiError::internal(e.to_string()))?;
    }
    validate_db_bytes(&db_bytes, &cfg.backup_dir).await?;

    // Safety snapshot of the current DB (plain copy incl. WAL sidecars;
    // vireonctl also takes a full bundle backup before calling restore).
    let mut safety: Option<(String, i64, String)> = None;
    if cfg.db_path.exists() {
        let name = format!("azarakhsh-pre-restore-{}-{}.db", now(), crate::random_hex(3));
        let dest = cfg.backup_dir.join(&name);
        if std::fs::copy(&cfg.db_path, &dest).is_ok() {
            for suffix in ["-wal", "-shm"] {
                let src = PathBuf::from(format!("{}{}", cfg.db_path.display(), suffix));
                if src.exists() {
                    let _ = std::fs::copy(&src,
                        PathBuf::from(format!("{}{}", dest.display(), suffix)));
                }
            }
            let bytes = std::fs::read(&dest).unwrap_or_default();
            let sha = sha256_hex(&bytes);
            let manifest = json!({"app": "vireon", "version": 1, "filename": name,
                "created_at": now(), "size_bytes": bytes.len(), "sha256": sha});
            let _ = std::fs::write(manifest_path(&dest), manifest.to_string());
            safety = Some((name, bytes.len() as i64, sha));
        }
    }

    // Stage next to the live DB, drop WAL sidecars, rename atomically.
    let db_dir = cfg.db_path.parent().filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    let staged = db_dir.join(format!(".vireon-restore-{}.tmp", crate::random_hex(6)));
    std::fs::write(&staged, &db_bytes).map_err(|e| ApiError::internal(e.to_string()))?;
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(
            PathBuf::from(format!("{}{}", cfg.db_path.display(), suffix)));
    }
    std::fs::rename(&staged, &cfg.db_path).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        ApiError::internal(format!("restore rename: {e}"))
    })?;

    // Migrate the restored DB to the current schema and record history.
    let pool = connect_db(&cfg.db_path).await
        .map_err(|e| ApiError::internal(format!("open restored database: {e}")))?;
    if let Some((name, size, sha)) = safety {
        let _ = sqlx::query("INSERT INTO backups(filename,size_bytes,sha256,created_at) VALUES(?,?,?,?)")
            .bind(name).bind(size).bind(sha).bind(now()).execute(&pool).await;
    }
    if input.parent().map(|p| same_dir(p, &cfg.backup_dir)).unwrap_or(false) {
        let filename = input.file_name().unwrap_or_default().to_string_lossy().to_string();
        let file_bytes = std::fs::read(input).unwrap_or_default();
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backups WHERE filename=?")
            .bind(&filename).fetch_one(&pool).await.unwrap_or(0);
        if exists == 0 {
            let _ = sqlx::query("INSERT INTO backups(filename,size_bytes,sha256,created_at) VALUES(?,?,?,?)")
                .bind(&filename).bind(file_bytes.len() as i64)
                .bind(sha256_hex(&file_bytes)).bind(now()).execute(&pool).await;
        } else {
            let _ = sqlx::query("UPDATE backups SET size_bytes=?,sha256=? WHERE filename=?")
                .bind(file_bytes.len() as i64).bind(sha256_hex(&file_bytes))
                .bind(&filename).execute(&pool).await;
        }
    }
    audit::log(&pool, None, "backup.restore",
        &input.file_name().unwrap_or_default().to_string_lossy(), "cli").await;
    pool.close().await;
    Ok(())
}

#[cfg(test)]
mod bundle_tests {
    use super::*;

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn tar_gzip_roundtrip_across_stored_blocks() {
        // >64KiB payload forces multiple stored DEFLATE blocks.
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let entries = vec![
            ("manifest.json".to_string(), b"{\"app\":\"vireon\"}".to_vec()),
            ("vireon.db".to_string(), big.clone()),
            ("config.toml".to_string(), b"[panel]\nport = 8080\n".to_vec()),
        ];
        let bundle = gzip_stored(&tar_bytes(&entries, 1_700_000_000).unwrap());
        assert!(is_gzip(&bundle));
        let tar = gunzip_stored(&bundle).unwrap();
        assert!(is_tar(&tar));
        let back = untar(&tar).unwrap();
        assert_eq!(back.len(), 3);
        assert_eq!(back[1].0, "vireon.db");
        assert_eq!(back[1].1, big);
        assert_eq!(back[2].1, b"[panel]\nport = 8080\n");
    }

    #[tokio::test]
    async fn encrypted_backup_roundtrip_via_env() {
        // Env is process-global; this is the only lib test using it.
        std::env::set_var("VIREON_BACKUP_PASSPHRASE", "test-passphrase-123");
        let dir = std::env::temp_dir().join(format!(
            "vireon-enc-test-{}-{}", std::process::id(), crate::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("vireon.db");
        let pool = crate::connect_db(&db).await.unwrap();
        let (filename, _size, _sha) =
            create_backup(&pool, &db, &dir.join("backups")).await.unwrap();
        assert!(filename.ends_with(".db.enc"), "{filename}");
        let file = dir.join("backups").join(&filename);
        let raw = std::fs::read(&file).unwrap();
        assert!(crate::secrets::is_encrypted_backup(&raw));
        assert!(!raw.windows(6).any(|w| w == b"SQLite"), "no plaintext header");
        // Validate + extract work with the passphrase set.
        let manifest = validate_backup_file(&file).await.unwrap();
        assert_eq!(manifest["encrypted"], true);
        let (db_bytes, _) = extract_db(&file).unwrap();
        assert!(db_bytes.starts_with(b"SQLite format 3"));
        // Without the passphrase it is a clear error, not plaintext.
        std::env::remove_var("VIREON_BACKUP_PASSPHRASE");
        let err = extract_db(&file).unwrap_err();
        assert!(err.1.contains("VIREON_BACKUP_PASSPHRASE"), "{}", err.1);
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_bundle_rejected() {
        let entries = vec![("vireon.db".to_string(), vec![7u8; 1000])];
        let mut bundle = gzip_stored(&tar_bytes(&entries, 0).unwrap());
        let mid = bundle.len() / 2;
        bundle[mid] ^= 0xFF;
        // Either the gzip CRC or the tar checksum must catch this.
        let rejected = match gunzip_stored(&bundle) {
            Err(_) => true,
            Ok(tar) => untar(&tar).is_err(),
        };
        assert!(rejected);
        assert!(gunzip_stored(b"not gzip").is_err());
        assert!(untar(b"short").is_err());
    }
}
