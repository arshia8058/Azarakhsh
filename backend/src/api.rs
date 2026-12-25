use crate::{audit, auth, backup, dashboard, geo, inbounds, maintenance, now, operators,
            protocols, servers, settings, speedtest, sponsor, subscriptions, sudoku_users, telegram, telemetry, updater, users, AppState};
use axum::{extract::{Request, State}, http::{header, StatusCode},
           middleware::{self, Next}, response::{IntoResponse, Response},
           routing::{delete, get, post, put}, Json, Router};

/// Stage 7 security headers on every response. CSP allows the built
/// frontend (self scripts/styles) plus the subscription page's inline
/// script/style; no external origins are needed anywhere.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("referrer-policy", "strict-origin-when-cross-origin".parse().unwrap());
    h.insert("content-security-policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; \
         style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
         base-uri 'self'; form-action 'self'".parse().unwrap());
    h.insert("permissions-policy",
        "camera=(), microphone=(), geolocation=()".parse().unwrap());
    resp
}

/// Stage 7 general API rate limit: per session cookie (hashed) or
/// client IP, in-memory sliding 60s window. Login has its own
/// persistent lockout; telemetry ingest is exempt (agent traffic).
async fn api_rate_limit(State(state): State<AppState>, req: Request, next: Next)
    -> Response
{
    let path = req.uri().path().to_string();
    if !path.starts_with("/api/")
        || path.starts_with("/api/telemetry/ingest")
        || path.starts_with("/api/telemetry/ack")
        || path == "/api/auth/login" {
        return next.run(req).await;
    }
    let key = req.headers().get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').find_map(|part| {
            part.trim().strip_prefix(&format!("{}=", auth::COOKIE))
                .map(|t| format!("session:{}", &crate::sha256_hex(t.as_bytes())[..16]))
        }))
        .unwrap_or_else(|| format!("ip:{}", auth::client_ip(req.headers())));
    let at = now();
    let limited = {
        let mut map = state.api_rate.lock().await;
        // Opportunistic cleanup keeps the map bounded on small hosts.
        if map.len() > 4096 {
            map.retain(|_, v| v.iter().any(|t| at - t < 60));
        }
        let list = map.entry(key).or_default();
        list.retain(|t| at - t < 60);
        if list.len() >= state.api_rate_limit_per_min as usize {
            true
        } else {
            list.push(at);
            false
        }
    };
    if limited {
        let mut resp = Json(serde_json::json!({"error": "rate limit exceeded"}))
            .into_response();
        *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        resp.headers_mut().insert("retry-after", "60".parse().unwrap());
        return resp;
    }
    next.run(req).await
}

/// GET /healthz — public liveness probe for the installer/vireonctl.
/// Deliberately cheap (no DB query): serve only binds after the DB has
/// opened and migrated, so answering at all means the panel is up.
async fn healthz() -> &'static str { "ok\n" }

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/sessions", get(auth::list_sessions))
        .route("/api/auth/sessions/{id}", delete(auth::revoke_session))
        .route("/api/auth/force-logout", post(auth::force_logout))
        .route("/api/version", get(settings::version_check))
        .route("/api/dashboard", get(dashboard::dashboard))
        .route("/api/users", get(users::list).post(users::create))
        .route("/api/users/bulk", post(users::bulk))
        .route("/api/users/export.csv", get(users::export_csv))
        .route("/api/users/maintenance", post(users::maintenance))
        .route("/api/operators", get(operators::list).post(operators::create))
        .route("/api/operators/{id}", get(operators::detail)
            .put(operators::update).patch(operators::update).delete(operators::delete))
        .route("/api/operators/{id}/enable", post(operators::enable))
        .route("/api/operators/{id}/disable", post(operators::disable))
        .route("/api/operators/{id}/reset-password", post(operators::reset_password))
        .route("/api/users/{id}", get(users::detail).put(users::update).patch(users::update).delete(users::delete))
        .route("/api/users/{id}/enable", post(users::enable))
        .route("/api/users/{id}/disable", post(users::disable))
        .route("/api/users/{id}/extend", post(users::extend))
        .route("/api/users/{id}/add-volume", post(users::add_volume))
        .route("/api/users/{id}/reset-usage", post(users::reset_usage))
        .route("/api/users/{id}/links", get(users::links))
        .route("/api/users/{id}/events", get(users::events))
        .route("/api/users/{id}/subscription", get(subscriptions::get_status))
        .route("/api/users/{id}/subscription/rotate", post(subscriptions::rotate))
        .route("/api/users/{id}/subscription/revoke", post(subscriptions::revoke))
        // Frontend aliases (frontend/API_ASSUMPTIONS.md)
        .route("/api/subscriptions", get(subscriptions::list_subscriptions))
        .route("/api/subscriptions/{id}/rotate", post(subscriptions::rotate_by_id))
        .route("/api/subscriptions/{id}/revoke", post(subscriptions::revoke_by_id))
        .route("/api/sudoku-users", get(sudoku_users::list).post(sudoku_users::create))
        .route("/api/sudoku-users/{id}", put(sudoku_users::update).patch(sudoku_users::update).delete(sudoku_users::delete))
        .route("/api/sudoku-users/{id}/rotate-token", post(sudoku_users::rotate_token))
        .route("/api/sponsor-channels", get(sponsor::list).post(sponsor::create))
        .route("/api/sponsor-channels/system", put(sponsor::set_system))
        .route("/api/sponsor-channels/mtproto-stats", get(sponsor::mtproto_stats))
        .route("/api/sponsor-channels/{id}", put(sponsor::update).patch(sponsor::update).delete(sponsor::delete))
        .route("/api/sponsor-channels/{id}/rotate-secret", post(sponsor::rotate_secret))
        .route("/api/sponsor-channels/{id}/assignments", put(sponsor::set_assignments))
        .route("/api/protocols", get(protocols::list_protocols))
        .route("/api/protocols/validate", post(protocols::validate))
        .route("/api/protocols/diagnostics", get(protocols::diagnostics))
        .route("/api/sync-status", post(protocols::sync_status))
        .route("/api/protocols/{protocol}", put(protocols::update_protocol))
        .route("/api/protocols/{protocol}/server-config", get(protocols::get_server_config))
        .route("/api/protocols/{protocol}/service", post(protocols::service_action))
        .route("/api/inbounds", get(inbounds::list).post(inbounds::create))
        .route("/api/inbounds/config", get(inbounds::core_config))
        .route("/api/inbounds/ports", get(inbounds::ports))
        .route("/api/inbounds/nginx", get(inbounds::nginx_routes))
        .route("/api/inbounds/{id}", put(inbounds::update).delete(inbounds::delete))
        .route("/api/server", get(servers::server_info))
        .route("/api/server/health", get(servers::health))
        .route("/api/server/health-check", get(servers::health_check))
        .route("/api/server/geo/detect", post(geo::detect))
        .route("/api/server/logs", get(servers::logs))
        .route("/api/servers", get(servers::list_servers))
        .route("/api/servers/stats", get(servers::stats))
        .route("/api/servers/health", get(servers::health))
        .route("/api/backup", get(backup::list).post(backup::create))
        .route("/api/backup/{id}", delete(backup::delete))
        .route("/api/backup/{id}/validate", post(backup::validate))
        .route("/api/backup/{id}/restore", post(backup::restore))
        .route("/api/backup/{id}/download", get(backup::download))
        // Frontend aliases for backups (plural)
        .route("/api/backups", get(backup::list).post(backup::create))
        .route("/api/backups/{id}", delete(backup::delete))
        .route("/api/backups/{id}/validate", post(backup::validate))
        .route("/api/backups/{id}/restore", post(backup::restore))
        .route("/api/backups/{id}/download", get(backup::download))
        .route("/api/settings", get(settings::get_settings).put(settings::update_settings))
        .route("/api/settings/maintenance", post(maintenance::run_now))
        .route("/api/settings/cleanup", post(maintenance::cleanup))
        .route("/api/telegram/status", get(telegram::status))
        .route("/api/telegram/test", post(telegram::test_send))
        .route("/api/audit", get(audit::list))
        .route("/api/logs", get(audit::list_logs))
        .route("/api/connections", get(telemetry::list_connections))
        .route("/api/connections/{id}/disconnect", post(telemetry::request_disconnect))
        .route("/api/users/{id}/connections", get(telemetry::user_connections))
        .route("/api/telemetry/status", get(telemetry::status))
        .route("/api/telemetry/token/rotate", post(telemetry::rotate_token))
        .route("/api/server/resources/history", get(servers::resources_history))
        .route("/api/speedtest", get(speedtest::get).post(speedtest::start))
        .route("/api/update/status", get(updater::status))
        .route("/api/update/check", post(updater::check))
        .route("/api/update/apply", post(updater::apply))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_auth));

    let frontend_dir = state.frontend_dir.clone();
    let rate_state = state.clone();
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(servers::health))
        .route("/api/auth/status", get(auth::status))
        .route("/api/auth/setup", post(auth::setup))
        .route("/api/auth/login", post(auth::login))
        .route("/sub/{token}", get(subscriptions::public_sub))
        .route("/sub/{token}/wireguard.conf", get(subscriptions::public_wireguard_conf))
        .route("/sub/{token}/amneziawg.conf", get(subscriptions::public_amneziawg_conf))
        .route("/api/sub/{token}/info", get(subscriptions::public_info))
        .route("/sudoku-sub/{token}", get(sudoku_users::public_sub))
        // Core-agent telemetry: token-header auth inside the handlers,
        // deliberately outside the session/CSRF middleware.
        .route("/api/telemetry/ingest", post(telemetry::ingest))
        .route("/api/telemetry/ack", post(telemetry::ack))
        .merge(protected)
        .with_state(state);

    // Serve the built frontend when a frontend dir is configured
    // (config [panel] frontend_dir, or VIREON_FRONTEND_DIR/VIREON_STATIC_DIR);
    // API-only otherwise.
    let app = match frontend_dir {
        Some(dir) if dir.is_dir() => {
            let index = dir.join("index.html");
            app.fallback_service(
                tower_http::services::ServeDir::new(&dir)
                    .fallback(tower_http::services::ServeFile::new(index)))
        }
        Some(dir) => {
            tracing::warn!("frontend_dir {} does not exist; serving API only", dir.display());
            app
        }
        None => app,
    };
    let log_state = rate_state.clone();
    app.layer(middleware::from_fn_with_state(rate_state, api_rate_limit))
        .layer(middleware::from_fn(security_headers))
        // Outermost: structured request log sees the final status
        // (including rate-limit 429s) and strips the actor header.
        .layer(middleware::from_fn_with_state(log_state, audit::request_log))
}
