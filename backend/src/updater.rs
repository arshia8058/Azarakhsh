//! Panel self-update from GitHub (بخش آپدیت).
//!
//! Owner-only. Flow, all real, nothing faked:
//!   1. Check: GET api.github.com/repos/<repo>/releases/latest.
//!      A release with a tarball asset + a SHA256 checksum asset is
//!      installable. No release (404) -> fall back to the `clean`
//!      branch head and say honestly that one-click install needs a
//!      published release asset; never invent a version.
//!   2. Apply: download asset (size-capped), verify SHA-256 against
//!      the checksum asset from the same release, extract with the
//!      system `tar` after rejecting absolute/`..` entries, sanity
//!      run the new binary `--version`, back up DB (VACUUM INTO) +
//!      current binary + frontend, install atomically (rename),
//!      spawn a detached watchdog that health-checks the panel and
//!      rolls back binary+frontend if it does not come back, then
//!      restart (VIREON_UPDATE_RESTART_CMD, else systemctl, else
//!      re-exec self).
//!
//! Env: VIREON_UPDATE_REPO (default arshia8058/Azarakhsh, legacy fallback arshia8058/Vireon),
//! VIREON_UPDATE_BRANCH (default clean), VIREON_COMMIT (build commit
//! shown in UI), VIREON_UPDATE_RESTART_CMD, VIREON_GITHUB_TOKEN
//! (optional, private repos / rate limits; never logged).
use crate::{audit, auth::AdminCtx, ApiError, ApiResult, AppState};
use axum::{extract::State, Extension, Json};
use serde_json::{json, Value};
use std::{path::{Path, PathBuf}, sync::Arc, time::Duration};
use tokio::sync::Mutex;

const MAX_ASSET_BYTES: u64 = 300 * 1024 * 1024;

#[derive(Clone, Default)]
pub struct UpdateState { inner: Arc<Mutex<Job>> }

#[derive(Clone, Default)]
struct Job {
    running: bool,
    phase: String,          // idle|checking|downloading|verifying|backing_up|installing|restarting|done|error
    started_at: i64,
    finished_at: i64,
    check: Option<Value>,   // last check result
    log: Vec<String>,
    error: Option<String>,
}
impl Job {
    fn say(&mut self, msg: impl Into<String>) {
        let m = msg.into();
        tracing::info!("update: {m}");
        self.log.push(format!("[{}] {}", crate::now(), m));
        if self.log.len() > 200 { self.log.drain(..self.log.len() - 200); }
    }
    fn to_json(&self) -> Value {
        json!({
            "running": self.running, "phase": if self.phase.is_empty() { "idle" } else { &self.phase },
            "started_at": if self.started_at > 0 { json!(self.started_at) } else { Value::Null },
            "finished_at": if self.finished_at > 0 { json!(self.finished_at) } else { Value::Null },
            "check": self.check, "log": self.log, "error": self.error,
        })
    }
}

pub fn repo() -> String {
    let r = std::env::var("VIREON_UPDATE_REPO")
        .or_else(|_| std::env::var("AZARAKHSH_UPDATE_REPO"))
        .unwrap_or_else(|_| "arshia8058/Azarakhsh".into());
    let r = r.trim().trim_matches('/').to_string();
    if valid_repo(&r) { r } else { "arshia8058/Azarakhsh".into() }
}
pub fn valid_repo(r: &str) -> bool {
    let mut it = r.split('/');
    let ok = |s: &str| !s.is_empty() && s.len() <= 100 && !s.starts_with('.') && !s.contains("..")
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    matches!((it.next(), it.next(), it.next()), (Some(a), Some(b), None) if ok(a) && ok(b))
}
fn branch() -> String {
    let b = std::env::var("VIREON_UPDATE_BRANCH").unwrap_or_else(|_| "clean".into());
    let b = b.trim().to_string();
    if !b.is_empty() && b.len() <= 100
        && b.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')) { b }
    else { "clean".into() }
}
pub fn current_commit() -> Option<String> {
    std::env::var("VIREON_COMMIT").or_else(|_| std::env::var("AZARAKHSH_COMMIT")).ok()
        .map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
        .or_else(|| option_env!("AZARAKHSH_COMMIT").map(|s| s.to_string()))
}

/// Parse "v1.2.3" / "1.2" into comparable tuple.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let core = v.split(['-', '+']).next()?;
    let mut p = core.split('.');
    let a: u64 = p.next()?.parse().ok()?;
    let b: u64 = p.next().unwrap_or("0").parse().ok()?;
    let c: u64 = p.next().unwrap_or("0").parse().ok()?;
    Some((a, b, c))
}
pub fn update_available(latest: &str, current: &str) -> Option<bool> {
    Some(parse_version(latest)? > parse_version(current)?)
}

/// Pick (tarball, checksum) assets from a GitHub release JSON.
/// Tarball: *.tar.gz preferring azarakhsh/vireon in the name.
/// Checksum: SHA256SUMS*, *.sha256, checksums*.
pub fn pick_assets(release: &Value) -> (Option<Value>, Option<Value>) {
    let assets = release["assets"].as_array().cloned().unwrap_or_default();
    let name = |a: &Value| a["name"].as_str().unwrap_or("").to_lowercase();
    let mut tarballs: Vec<&Value> = assets.iter()
        .filter(|a| name(a).ends_with(".tar.gz") || name(a).ends_with(".tgz")).collect();
    tarballs.sort_by_key(|a| {
        let n = name(a);
        if n.contains("azarakhsh") { 0 } else if n.contains("adrakhsh") { 1 } else if n.contains("vireon") { 2 } else { 3 }
    });
    let tarball = tarballs.first().map(|a| (*a).clone());
    let checksum = assets.iter().find(|a| {
        let n = name(a);
        n.contains("sha256") || n.contains("checksums")
    }).cloned();
    (tarball, checksum)
}

/// Extract the expected hash for `asset_name` from checksum file text
/// ("<hash>  <name>" lines, or a bare hash).
pub fn expected_hash(text: &str, asset_name: &str) -> Option<String> {
    let is_hash = |s: &str| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit());
    let mut bare = None;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() || !is_hash(parts[0]) { continue; }
        if parts.len() == 1 { bare = Some(parts[0].to_lowercase()); continue; }
        let file = parts[1].trim_start_matches('*').rsplit('/').next().unwrap_or("");
        if file == asset_name { return Some(parts[0].to_lowercase()); }
    }
    bare
}

/// Reject tar entries that could escape the staging dir.
pub fn safe_tar_entry(entry: &str) -> bool {
    let e = entry.trim();
    !e.is_empty() && !e.starts_with('/') && !e.starts_with('\\')
        && !e.split('/').any(|p| p == "..")
}

fn gh_client() -> Result<reqwest::Client, String> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(reqwest::header::USER_AGENT,
        "AZARAKHSH-Panel-Updater".parse().unwrap());
    headers.insert(reqwest::header::ACCEPT,
        "application/vnd.github+json".parse().unwrap());
    if let Ok(tok) = std::env::var("VIREON_GITHUB_TOKEN") {
        let tok = tok.trim();
        if !tok.is_empty() {
            if let Ok(v) = format!("Bearer {tok}").parse() {
                headers.insert(reqwest::header::AUTHORIZATION, v);
            }
        }
    }
    reqwest::Client::builder().timeout(Duration::from_secs(30))
        .default_headers(headers).build().map_err(|e| e.to_string())
}

async fn gh_get(client: &reqwest::Client, url: &str) -> Result<(u16, Value), String> {
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// Real check against GitHub. Pure-ish: network only, no state.
/// Primary repo (Azarakhsh after rename) + legacy fallback until
/// the GitHub repo rename lands; GitHub redirects renamed repos,
/// but a not-yet-renamed repo 404s under the new name.
pub fn repo_candidates() -> Vec<String> {
    let primary = repo();
    let mut out = vec![primary.clone()];
    for legacy in ["arshia8058/Vireon"] {
        if primary != legacy { out.push(legacy.into()); }
    }
    out
}

pub async fn check_github() -> Result<Value, String> {
    let mut last_err = String::new();
    for repo in repo_candidates() {
        match check_github_repo(&repo).await {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn check_github_repo(repo: &str) -> Result<Value, String> {
    let repo = repo.to_string();
    let client = gh_client()?;
    let (status, rel) = gh_get(&client,
        &format!("https://api.github.com/repos/{repo}/releases/latest")).await?;
    if status == 200 {
        let tag = rel["tag_name"].as_str().unwrap_or("").to_string();
        let (tarball, checksum) = pick_assets(&rel);
        let installable = tarball.is_some() && checksum.is_some();
        return Ok(json!({
            "source": "release", "repo": repo,
            "current_version": crate::VERSION, "current_commit": current_commit(),
            "latest_version": tag.trim_start_matches(['v', 'V']),
            "tag": tag, "name": rel["name"], "notes": rel["body"],
            "published_at": rel["published_at"], "html_url": rel["html_url"],
            "update_available": update_available(&tag, crate::VERSION),
            "installable": installable,
            "asset": tarball.as_ref().map(|a| json!({
                "name": a["name"], "size": a["size"],
                "download_url": a["browser_download_url"] })),
            "checksum_asset": checksum.as_ref().map(|a| json!({
                "name": a["name"], "download_url": a["browser_download_url"] })),
            "note": if installable { Value::Null } else { json!(
                "release exists but has no tarball+SHA256 checksum asset; one-click update is not possible") },
        }));
    }
    if status != 404 {
        return Err(format!("GitHub releases API returned HTTP {status}"));
    }
    // No release yet: report branch head honestly.
    let br = branch();
    let (s2, b) = gh_get(&client,
        &format!("https://api.github.com/repos/{repo}/branches/{br}")).await?;
    if s2 != 200 { return Err(format!("GitHub branch API returned HTTP {s2}")); }
    let head = b["commit"]["sha"].as_str().unwrap_or("").to_string();
    let cur = current_commit();
    Ok(json!({
        "source": "branch", "repo": repo, "branch": br,
        "current_version": crate::VERSION, "current_commit": cur,
        "latest_version": Value::Null, "latest_commit": head,
        "commit_message": b["commit"]["commit"]["message"],
        "commit_date": b["commit"]["commit"]["committer"]["date"],
        "html_url": format!("https://github.com/{repo}/tree/{br}"),
        "update_available": match (&cur, head.is_empty()) {
            (Some(c), false) => json!(!head.starts_with(c.as_str()) && !c.starts_with(&head[..head.len().min(40)])),
            _ => Value::Null,
        },
        "installable": false,
        "note": "no GitHub release published yet; publish a release with a tarball asset and SHA256SUMS to enable one-click update",
    }))
}

fn status_json(state: &AppState, job: &Job) -> Value {
    let _ = state;
    json!({
        "current_version": crate::VERSION, "current_commit": current_commit(),
        "repo": repo(), "branch": branch(), "job": job.to_json(),
    })
}

pub async fn status(State(state): State<AppState>,
    Extension(ctx): Extension<AdminCtx>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    let job = state.update.inner.lock().await.clone();
    Ok(Json(status_json(&state, &job)))
}

pub async fn check(State(state): State<AppState>,
    Extension(ctx): Extension<AdminCtx>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    {
        let mut job = state.update.inner.lock().await;
        if job.running { return Err(ApiError::conflict("update job already running")); }
        job.running = true; job.phase = "checking".into();
        job.started_at = crate::now(); job.finished_at = 0; job.error = None;
        job.say(format!("checking github.com/{} for a newer release", repo()));
    }
    let result = check_github().await;
    let mut job = state.update.inner.lock().await;
    job.running = false; job.finished_at = crate::now();
    match result {
        Ok(v) => {
            job.phase = "idle".into();
            job.say(format!("check done: source={} latest={}",
                v["source"].as_str().unwrap_or("?"),
                v["latest_version"].as_str().unwrap_or("-")));
            job.check = Some(v);
            Ok(Json(status_json(&state, &job)))
        }
        Err(e) => {
            job.phase = "error".into(); job.error = Some(e.clone());
            job.say(format!("check failed: {e}"));
            Ok(Json(status_json(&state, &job)))
        }
    }
}

pub async fn apply(State(state): State<AppState>,
    Extension(ctx): Extension<AdminCtx>) -> ApiResult<Json<Value>> {
    if !ctx.is_owner() { return Err(ApiError::forbidden("owner only")); }
    {
        let mut job = state.update.inner.lock().await;
        if job.running { return Err(ApiError::conflict("update job already running")); }
        job.running = true; job.phase = "checking".into();
        job.started_at = crate::now(); job.finished_at = 0; job.error = None;
        job.log.clear();
        job.say("update requested by owner");
    }
    let pool = state.pool().await;
    audit::log(&pool, Some(ctx.admin_id), "update.apply", "panel", "panel update started").await;
    let st = state.clone();
    tokio::spawn(async move {
        if let Err(e) = run_update(st.clone()).await {
            let mut job = st.update.inner.lock().await;
            job.running = false; job.phase = "error".into();
            job.finished_at = crate::now(); job.error = Some(e.clone());
            job.say(format!("update failed: {e}"));
        }
    });
    let job = state.update.inner.lock().await.clone();
    Ok(Json(status_json(&state, &job)))
}

async fn set_phase(state: &AppState, phase: &str, msg: impl Into<String>) {
    let mut job = state.update.inner.lock().await;
    job.phase = phase.into(); job.say(msg);
}

async fn run_update(state: AppState) -> Result<(), String> {
    // 1. Fresh check; only a release with asset+checksum installs.
    let check = check_github().await?;
    {
        let mut job = state.update.inner.lock().await;
        job.check = Some(check.clone());
    }
    if check["installable"].as_bool() != Some(true) {
        return Err(check["note"].as_str()
            .unwrap_or("no installable release asset").to_string());
    }
    let asset_name = check["asset"]["name"].as_str().unwrap_or("").to_string();
    let asset_url = check["asset"]["download_url"].as_str().unwrap_or("").to_string();
    let sum_url = check["checksum_asset"]["download_url"].as_str().unwrap_or("").to_string();
    if asset_name.is_empty() || !asset_url.starts_with("https://") || !sum_url.starts_with("https://") {
        return Err("release asset URLs missing or not HTTPS".into());
    }
    let client = gh_client()?;
    // 2. Download checksum + asset (capped), verify SHA-256.
    set_phase(&state, "downloading", format!("downloading {asset_name}")).await;
    let sum_text = client.get(&sum_url).send().await.map_err(|e| e.to_string())?
        .error_for_status().map_err(|e| e.to_string())?
        .text().await.map_err(|e| e.to_string())?;
    let expected = expected_hash(&sum_text, &asset_name)
        .ok_or("checksum asset has no SHA-256 for the tarball")?;
    let resp = client.get(&asset_url).send().await.map_err(|e| e.to_string())?
        .error_for_status().map_err(|e| e.to_string())?;
    if resp.content_length().map(|n| n > MAX_ASSET_BYTES).unwrap_or(false) {
        return Err("release asset too large".into());
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_ASSET_BYTES { return Err("release asset too large".into()); }
    set_phase(&state, "verifying",
        format!("downloaded {} bytes, verifying SHA-256", bytes.len())).await;
    let actual = crate::sha256_hex(&bytes);
    if actual != expected {
        return Err(format!("SHA-256 mismatch (expected {expected}, got {actual}); nothing installed"));
    }
    // 3. Stage + extract safely with system tar.
    let ts = crate::now();
    let work = state.backup_dir.join(format!("update-{ts}"));
    let stage = work.join("stage");
    std::fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
    let tarball = work.join(&asset_name);
    std::fs::write(&tarball, &bytes).map_err(|e| e.to_string())?;
    let listing = run_cmd("tar", &["-tzf", &tarball.to_string_lossy()]).await?;
    for entry in listing.lines() {
        if !safe_tar_entry(entry) {
            return Err(format!("unsafe path in tarball: {entry}"));
        }
    }
    run_cmd("tar", &["-xzf", &tarball.to_string_lossy(), "-C",
        &stage.to_string_lossy()]).await?;
    let (new_bin, new_front) = find_payload(&stage)
        .ok_or("tarball has no app/vireon binary (expected app/vireon + app/frontend)")?;
    // Sanity: new binary must run and print a version.
    let ver = run_cmd(&new_bin.to_string_lossy(), &["--version"]).await
        .map_err(|e| format!("new binary does not run: {e}"))?;
    set_phase(&state, "backing_up",
        format!("checksum OK, new binary reports: {}", ver.trim())).await;
    // 4. Backup DB + current binary + frontend.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let backup = work.join("backup");
    std::fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
    {
        let pool = state.pool().await;
        let dest = backup.join("vireon.db");
        sqlx::query("VACUUM INTO ?").bind(dest.to_string_lossy().to_string())
            .execute(&pool).await.map_err(|e| format!("DB backup failed: {e}"))?;
    }
    std::fs::copy(&exe, backup.join("vireon")).map_err(|e| e.to_string())?;
    let front_dir = state.frontend_dir.clone();
    if let Some(fd) = &front_dir {
        if fd.exists() { copy_dir(fd, &backup.join("frontend"))?; }
    }
    set_phase(&state, "installing",
        format!("backup saved in {}", backup.display())).await;
    // 5. Atomic install: binary via rename in same dir, frontend swap.
    install_binary(&new_bin, &exe)?;
    if let (Some(fd), Some(nf)) = (&front_dir, &new_front) {
        install_frontend(nf, fd, &work)?;
    }
    // 6. Watchdog rollback + restart.
    set_phase(&state, "restarting",
        "installed; restarting panel (watchdog will roll back if health check fails)").await;
    spawn_watchdog(&state, &exe, front_dir.as_deref(), &backup, &work);
    {
        let mut job = state.update.inner.lock().await;
        job.phase = "restarting".into(); job.finished_at = crate::now();
        job.say("restarting now; panel will be back in a few seconds");
    }
    restart_self(&exe);
    Ok(())
}

fn find_payload(stage: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let candidates = [
        stage.join("app/vireon"), stage.join("vireon"),
        stage.join("bin/vireon"), stage.join("app/azarakhsh"),
    ];
    let bin = candidates.into_iter().find(|p| p.is_file())?;
    let front = [stage.join("app/frontend"), stage.join("frontend")]
        .into_iter().find(|p| p.is_dir());
    Some((bin, front))
}

fn install_binary(new_bin: &Path, exe: &Path) -> Result<(), String> {
    let dir = exe.parent().ok_or("no exe dir")?;
    let tmp = dir.join(".vireon.update.tmp");
    std::fs::copy(new_bin, &tmp).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, exe).map_err(|e| format!("atomic binary install failed: {e}"))
}

fn install_frontend(new_front: &Path, dest: &Path, work: &Path) -> Result<(), String> {
    let staged = work.join("frontend.new");
    copy_dir(new_front, &staged)?;
    let old = work.join("frontend.old");
    if dest.exists() {
        std::fs::rename(dest, &old).map_err(|e| e.to_string())?;
    }
    match std::fs::rename(&staged, dest) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Cross-device rename: copy, and restore old on failure.
            match copy_dir(&staged, dest) {
                Ok(()) => Ok(()),
                Err(e2) => {
                    let _ = std::fs::remove_dir_all(dest);
                    let _ = std::fs::rename(&old, dest);
                    Err(format!("frontend install failed: {e} / {e2}"))
                }
            }
        }
    }
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let to = dst.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else {
            std::fs::copy(entry.path(), &to).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

async fn run_cmd(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = tokio::process::Command::new(prog).args(args)
        .output().await.map_err(|e| format!("{prog}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{prog} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Detached shell watchdog: wait for /healthz; on failure restore
/// backup binary+frontend and restart again. Best-effort, logged to
/// <work>/watchdog.log. Paths are single-quoted.
fn spawn_watchdog(state: &AppState, exe: &Path, front: Option<&Path>,
                  backup: &Path, work: &Path) {
    let q = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"));
    let port = state.panel_port;
    let front_restore = match front {
        Some(fd) => format!(
            "if [ -d {b}/frontend ]; then rm -rf {f}; cp -r {b}/frontend {f}; fi",
            b = q(backup), f = q(fd)),
        None => "true".into(),
    };
    let restart = restart_cmd_shell(exe);
    let script = format!(
        "#!/bin/sh\n\
         exec >> {log} 2>&1\n\
         echo \"watchdog start $(date)\"\n\
         for i in $(seq 1 30); do sleep 2; \
           if curl -fsS -m 3 http://127.0.0.1:{port}/healthz >/dev/null 2>&1; then \
             echo \"health OK after update\"; exit 0; fi; done\n\
         echo \"health check FAILED, rolling back\"\n\
         cp {b}/vireon {exe}.rollback && chmod 755 {exe}.rollback && mv {exe}.rollback {exe}\n\
         {front_restore}\n\
         {restart}\n\
         echo \"rollback restart issued\"\n",
        log = q(&work.join("watchdog.log")), b = q(backup), exe = q(exe));
    let path = work.join("watchdog.sh");
    if std::fs::write(&path, script).is_ok() {
        let _ = std::process::Command::new("sh").arg(&path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

fn restart_cmd_shell(exe: &Path) -> String {
    if let Ok(cmd) = std::env::var("VIREON_UPDATE_RESTART_CMD") {
        if !cmd.trim().is_empty() { return cmd; }
    }
    format!("systemctl restart vireon.service 2>/dev/null || \
             (pkill -x vireon; sleep 1; nohup '{}' serve >/dev/null 2>&1 &)",
        exe.to_string_lossy().replace('\'', "'\\''"))
}

fn restart_self(exe: &Path) {
    // Give the HTTP response a moment to flush, then restart.
    let exe = exe.to_path_buf();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(800));
        if let Ok(cmd) = std::env::var("VIREON_UPDATE_RESTART_CMD") {
            if !cmd.trim().is_empty() {
                let _ = std::process::Command::new("sh").arg("-c").arg(cmd).spawn();
                std::thread::sleep(Duration::from_secs(2));
                std::process::exit(0);
            }
        }
        let sys = std::process::Command::new("systemctl")
            .args(["restart", "vireon.service"]).status();
        if matches!(sys, Ok(s) if s.success()) {
            std::thread::sleep(Duration::from_secs(2));
            std::process::exit(0);
        }
        // Fallback: re-exec the (new) binary with the same args, then exit.
        let args: Vec<String> = std::env::args().skip(1).collect();
        let _ = std::process::Command::new(&exe).args(&args).spawn();
        std::thread::sleep(Duration::from_millis(500));
        std::process::exit(0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repo_validation() {
        assert!(valid_repo("arshia8058/Azarakhsh"));
        assert!(!valid_repo("a/b/c"));
        assert!(!valid_repo("../etc"));
        assert!(!valid_repo("a b/c"));
    }
    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(update_available("v0.2.0", "0.1.0"), Some(true));
        assert_eq!(update_available("v0.1.0", "0.1.0"), Some(false));
        assert_eq!(update_available("junk", "0.1.0"), None);
    }
    #[test]
    fn assets_and_hash() {
        let rel = json!({"assets": [
            {"name": "notes.txt", "browser_download_url": "https://x/n"},
            {"name": "azarakhsh-v0.2.0.tar.gz", "browser_download_url": "https://x/a", "size": 10},
            {"name": "SHA256SUMS", "browser_download_url": "https://x/s"},
        ]});
        let (t, c) = pick_assets(&rel);
        assert_eq!(t.unwrap()["name"], "azarakhsh-v0.2.0.tar.gz");
        assert_eq!(c.unwrap()["name"], "SHA256SUMS");
        let h = "a".repeat(64);
        assert_eq!(expected_hash(&format!("{h}  azarakhsh-v0.2.0.tar.gz\n"),
            "azarakhsh-v0.2.0.tar.gz"), Some(h.clone()));
        assert_eq!(expected_hash(&h, "other.tar.gz"), Some(h));
        assert_eq!(expected_hash("nope", "x"), None);
    }
    #[test]
    fn tar_safety() {
        assert!(safe_tar_entry("app/vireon"));
        assert!(!safe_tar_entry("../etc/passwd"));
        assert!(!safe_tar_entry("/etc/passwd"));
        assert!(!safe_tar_entry("app/../../x"));
    }
}
