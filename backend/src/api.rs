use crate::{audit, auth, backup, dashboard, geo, inbounds, protocols, servers, settings, subscriptions,
            telegram, users, AppState};
use axum::{middleware, routing::{delete, get, post, put}, Router};

/// GET /healthz — public liveness probe for the installer/vireonctl.
/// Deliberately cheap (no DB query): serve only binds after the DB has
/// opened and migrated, so answering at all means the panel is up.
async fn healthz() -> &'static str { "ok\n" }

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/dashboard", get(dashboard::dashboard))
        .route("/api/users", get(users::list).post(users::create))
        .route("/api/users/bulk", post(users::bulk))
        .route("/api/users/{id}", get(users::detail).put(users::update).patch(users::update).delete(users::delete))
        .route("/api/users/{id}/enable", post(users::enable))
        .route("/api/users/{id}/disable", post(users::disable))
        .route("/api/users/{id}/extend", post(users::extend))
        .route("/api/users/{id}/add-volume", post(users::add_volume))
        .route("/api/users/{id}/reset-usage", post(users::reset_usage))
        .route("/api/users/{id}/links", get(users::links))
        .route("/api/users/{id}/subscription", get(subscriptions::get_status))
        .route("/api/users/{id}/subscription/rotate", post(subscriptions::rotate))
        .route("/api/users/{id}/subscription/revoke", post(subscriptions::revoke))
        // Frontend aliases (frontend/API_ASSUMPTIONS.md)
        .route("/api/subscriptions", get(subscriptions::list_subscriptions))
        .route("/api/subscriptions/{id}/rotate", post(subscriptions::rotate_by_id))
        .route("/api/subscriptions/{id}/revoke", post(subscriptions::revoke_by_id))
        .route("/api/protocols", get(protocols::list_protocols))
        .route("/api/protocols/validate", post(protocols::validate))
        .route("/api/protocols/diagnostics", get(protocols::diagnostics))
        .route("/api/protocols/{protocol}", put(protocols::update_protocol))
        .route("/api/protocols/{protocol}/server-config", get(protocols::get_server_config))
        .route("/api/protocols/{protocol}/service", post(protocols::service_action))
        .route("/api/inbounds", get(inbounds::list).post(inbounds::create))
        .route("/api/inbounds/config", get(inbounds::core_config))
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
        .route("/api/telegram/status", get(telegram::status))
        .route("/api/telegram/test", post(telegram::test_send))
        .route("/api/audit", get(audit::list))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_auth));

    let frontend_dir = state.frontend_dir.clone();
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(servers::health))
        .route("/api/auth/status", get(auth::status))
        .route("/api/auth/setup", post(auth::setup))
        .route("/api/auth/login", post(auth::login))
        .route("/sub/{token}", get(subscriptions::public_sub))
        .route("/sub/{token}/wireguard.conf", get(subscriptions::public_wireguard_conf))
        .route("/sub/{token}/openvpn.ovpn", get(subscriptions::public_openvpn_ovpn))
        .route("/api/sub/{token}/info", get(subscriptions::public_info))
        .merge(protected)
        .with_state(state);

    // Serve the built frontend when a frontend dir is configured
    // (config [panel] frontend_dir, or VIREON_FRONTEND_DIR/VIREON_STATIC_DIR);
    // API-only otherwise.
    match frontend_dir {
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
    }
}
