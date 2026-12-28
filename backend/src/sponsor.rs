//! Telegram Sponsored Channel for the MTProto proxy.
//!
//! Reality of the protocol (verified against @MTProxybot flow and the
//! telemt/mtg docs): the channel is NOT encoded in the proxy secret.
//! The operator registers host:port + the bare 32-hex secret in
//! @MTProxybot, receives a 32-hex adtag, sets the promoted public
//! channel in the bot, and the CORE presents the adtag to Telegram's
//! middle proxies on every connection. mtg v2 removed adtag support,
//! so the core is telemt (middle-proxy mode, per-user ad tags).
//!
//! Model: each sponsor channel is a secret GROUP. The channel owns one
//! proxy secret (registered in @MTProxybot -> its adtag); panel users
//! assigned to the channel get tg:// links with that group's secret,
//! everyone else keeps the default shared secret.
//!
//! Split instances (chunk 2): while a sponsor is ACTIVE, two telemt
//! instances run behind the same public front port, split by FakeTLS
//! SNI in nginx stream (ssl_preread):
//!   sponsor instance (telemt.toml, middle-proxy): sponsor groups +
//!     ad tags; the non-sponsor secret stays as a grace entry so
//!     pre-split links keep working until subscription refresh.
//!   direct instance (telemt-direct.toml, direct-DC): non-sponsor
//!     (opted-out / non-assigned) users only, own SNI + loopback port,
//!     no ad tags — they never pay the middle-proxy hop.
//! With NO sponsor active there is a single direct-DC instance exactly
//! as before (all groups, sponsor SNI); the direct instance config is
//! absent and sync stops/removes it. The direct instance is prepared
//! whenever a sponsor is active, even if nobody has opted out yet, so
//! flipping a user's sponsor checkbox works after one subscription
//! refresh + one sync poll, with no extra deploy step.
//! Changing a channel secret invalidates its old links AND its
//! @MTProxybot registration (new secret must be re-registered for a
//! new adtag) — the API clears the adtag on rotation so the panel
//! never claims a sponsor that cannot show.

use crate::{now, protocols, random_hex, secrets, settings, ApiError, ApiResult, AppState};
use axum::{extract::{Path, State}, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

pub const SYSTEM_KEY: &str = "proto_sponsor_system_enabled";
/// Encrypted dedicated non-sponsor secret, generated lazily only
/// when a legacy channel reuses the shared secret (see below).
pub const DIRECT_SECRET_KEY: &str = "proto_mtproto_direct_secret";
/// telemt control API loopback ports (stats endpoint). Sponsor keeps
/// the historical 9091; the direct instance gets 9092 so both can run.
pub const SPONSOR_API_PORT: i64 = 9091;
pub const DIRECT_API_PORT: i64 = 9092;
pub const DEFAULT_SPONSOR_SNI: &str = "dl.google.com";
pub const DEFAULT_DIRECT_SNI: &str = "www.google.com";

/// SNI the sponsor instance actually presents (config fallback).
pub fn effective_sponsor_sni(sni: &str) -> &str {
    crate::protocols::effective_mtproto_sni(sni)
}

/// Direct-instance SNI: the configured proto_mtproto_direct_sni, else
/// a default DISTINCT from the sponsor SNI (nginx can only split the
/// two instances if the SNIs differ). Returns (sni, conflict) where
/// conflict means the configured value equalled the sponsor SNI and
/// the panel fell back — surfaced as a warning, never silently routed
/// to the wrong instance.
pub fn effective_direct_sni(configured: &str, sponsor_sni: &str)
    -> (String, bool)
{
    let sponsor = effective_sponsor_sni(sponsor_sni);
    let fallback = if sponsor.eq_ignore_ascii_case(DEFAULT_DIRECT_SNI) {
        DEFAULT_SPONSOR_SNI
    } else { DEFAULT_DIRECT_SNI };
    let configured = configured.trim();
    if configured.is_empty() { return (fallback.to_string(), false); }
    if configured.eq_ignore_ascii_case(sponsor) {
        return (fallback.to_string(), true);
    }
    (configured.to_string(), false)
}

#[derive(Debug, Clone)]
pub struct Channel {
    pub id: i64,
    pub name: String,
    pub username: String,
    pub secret: String,
    pub adtag: String,
    pub enabled: bool,
    pub apply_to_all: bool,
}

impl Channel {
    /// Honest status: "active" only when the system is on, the channel
    /// is enabled and a valid adtag is stored. Anything else cannot
    /// show a sponsored channel in Telegram.
    pub fn status(&self, system_enabled: bool) -> &'static str {
        if !system_enabled || !self.enabled { "disabled" }
        else if settings::valid_adtag(&self.adtag) { "active" }
        else { "incomplete" }
    }
    pub fn telemt_user(&self) -> String { format!("sponsor_{}", self.id) }
}

/// Normalize a channel reference: "@name", "name", "https://t.me/name"
/// -> "name". Telegram public usernames: 5-32 chars [a-z0-9_], must
/// start with a letter. Returns None for anything else (private
/// invite links are rejected: sponsored channels must be public).
pub fn normalize_username(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_string();
    for prefix in ["https://t.me/", "http://t.me/", "t.me/", "@"] {
        if let Some(rest) = s.to_ascii_lowercase().strip_prefix(prefix) {
            s = s[s.len() - rest.len()..].to_string();
            break;
        }
    }
    let s = s.trim().trim_end_matches('/').to_ascii_lowercase();
    if s.len() < 5 || s.len() > 32 { return None; }
    if !s.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) { return None; }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { return None; }
    Some(s)
}

pub fn system_enabled(map: &std::collections::HashMap<String, String>) -> bool {
    map.get(SYSTEM_KEY).map(|v| v != "0").unwrap_or(true)
}

async fn load_channels(pool: &SqlitePool) -> ApiResult<Vec<Channel>> {
    let rows = sqlx::query(
        "SELECT id,name,username,secret_encrypted,adtag_encrypted,enabled,apply_to_all \
         FROM sponsor_channels ORDER BY id").fetch_all(pool).await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(Channel {
            id: r.get("id"), name: r.get("name"), username: r.get("username"),
            secret: secrets::decrypt_secret(&r.get::<String, _>("secret_encrypted"))
                .map_err(|e| ApiError::internal(format!("sponsor secret: {e}")))?,
            adtag: secrets::decrypt_secret(&r.get::<String, _>("adtag_encrypted"))
                .map_err(|e| ApiError::internal(format!("sponsor adtag: {e}")))?,
            enabled: r.get::<i64, _>("enabled") != 0,
            apply_to_all: r.get::<i64, _>("apply_to_all") != 0,
        });
    }
    Ok(out)
}

/// One-time import of the legacy single sponsor settings
/// (proto_mtproto_sponsor_channel / proto_mtproto_adtag from the
/// Protocols card) into a channel row that reuses the shared secret,
/// so an existing @MTProxybot registration keeps working unchanged.
pub async fn ensure_legacy_import(pool: &SqlitePool) -> ApiResult<()> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sponsor_channels")
        .fetch_one(pool).await?;
    if count > 0 { return Ok(()); }
    let map = settings::get_all(pool).await;
    let ps = settings::protocol_settings(&map, "mtproto");
    if ps.sponsor_channel.trim().is_empty() && ps.adtag.is_empty() { return Ok(()); }
    if !settings::valid_mtproto_secret(&ps.mtproto_secret) { return Ok(()); }
    let username = normalize_username(&ps.sponsor_channel).unwrap_or_default();
    let name = if username.is_empty() { ps.sponsor_channel.trim().to_string() }
        else { format!("@{username}") };
    let at = now();
    sqlx::query(
        "INSERT INTO sponsor_channels(name,username,secret_encrypted,adtag_encrypted,\
         enabled,apply_to_all,created_at,updated_at) VALUES(?,?,?,?,1,1,?,?)")
        .bind(name).bind(username)
        .bind(secrets::encrypt_secret(&ps.mtproto_secret).map_err(ApiError::internal)?)
        .bind(secrets::encrypt_secret(&ps.adtag).map_err(ApiError::internal)?)
        .bind(at).bind(at).execute(pool).await?;
    Ok(())
}

/// Effective sponsor channel for a panel user: explicit assignment
/// wins, else an apply-to-all channel, else none. Only channels that
/// are enabled with a valid adtag (system on) affect links; an
/// incomplete channel never silently changes a user's secret.
pub async fn effective_channel(pool: &SqlitePool, user_id: i64)
    -> ApiResult<Option<Channel>>
{
    ensure_legacy_import(pool).await?;
    // Per-user opt-out wins over assignment and apply-to-all.
    let opted_in: Option<i64> = sqlx::query_scalar(
        "SELECT sponsor_enabled FROM users WHERE id=?")
        .bind(user_id).fetch_optional(pool).await?;
    if opted_in == Some(0) { return Ok(None); }
    let map = settings::get_all(pool).await;
    if !system_enabled(&map) { return Ok(None); }
    let channels = load_channels(pool).await?;
    let usable = |c: &Channel| c.enabled && settings::valid_adtag(&c.adtag)
        && settings::valid_mtproto_secret(&c.secret);
    let assigned: Option<i64> = sqlx::query_scalar(
        "SELECT channel_id FROM sponsor_assignments WHERE user_id=?")
        .bind(user_id).fetch_optional(pool).await?;
    if let Some(cid) = assigned {
        if let Some(c) = channels.iter().find(|c| c.id == cid && usable(c)) {
            return Ok(Some(c.clone()));
        }
        // Assigned channel disabled/incomplete: fall back to default
        // secret (no sponsor), never to another channel silently.
        return Ok(None);
    }
    Ok(channels.into_iter().find(|c| c.apply_to_all && usable(c)))
}

/// True when an ACTIVE channel reuses the shared secret (legacy
/// import): then the shared secret itself carries the adtag, so a
/// non-sponsor user needs a different secret to truly opt out.
fn legacy_shared_active(channels: &[Channel], system_on: bool, shared: &str) -> bool {
    system_on && channels.iter().any(|c| c.enabled
        && settings::valid_adtag(&c.adtag)
        && c.secret.eq_ignore_ascii_case(shared))
}

/// Dedicated non-sponsor secret (telemt user "direct", no adtag),
/// generated once and stored encrypted. Only needed for the legacy
/// shared-secret channel; normal channels have their own secret and
/// opted-out users simply keep the shared default.
pub async fn ensure_direct_secret(pool: &SqlitePool, shared: &str,
                                  channels: &[Channel]) -> ApiResult<String> {
    let map = settings::get_all(pool).await;
    if let Some(enc) = map.get(DIRECT_SECRET_KEY) {
        if let Ok(secret) = secrets::decrypt_secret(enc) {
            if settings::valid_mtproto_secret(&secret)
                && !secret.eq_ignore_ascii_case(shared)
                && !channels.iter().any(|c| c.secret.eq_ignore_ascii_case(&secret)) {
                return Ok(secret);
            }
        }
    }
    let secret = random_hex(16);
    sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(DIRECT_SECRET_KEY)
        .bind(secrets::encrypt_secret(&secret).map_err(ApiError::internal)?)
        .execute(pool).await?;
    Ok(secret)
}

async fn stored_direct_secret(pool: &SqlitePool) -> String {
    let map = settings::get_all(pool).await;
    map.get(DIRECT_SECRET_KEY)
        .and_then(|enc| secrets::decrypt_secret(enc).ok())
        .filter(|s| settings::valid_mtproto_secret(s))
        .unwrap_or_default()
}

/// (secret, SNI) a user's tg:// link must carry. Sponsor users are
/// unchanged (channel secret + sponsor SNI). While a sponsor is
/// active, non-sponsor users get the direct instance: direct SNI +
/// the direct secret (legacy shared-secret channel) or the shared
/// secret (normal channels). With no sponsor active everyone stays
/// on the single direct-DC instance with the sponsor SNI, as before.
pub async fn effective_link(pool: &SqlitePool, user_id: i64, shared: &str,
                            sponsor_sni: &str, direct_sni: &str)
    -> ApiResult<(String, String)>
{
    if let Some(c) = effective_channel(pool, user_id).await? {
        return Ok((c.secret, effective_sponsor_sni(sponsor_sni).to_string()));
    }
    let map = settings::get_all(pool).await;
    let channels = load_channels(pool).await?;
    let system_on = system_enabled(&map);
    if !sponsor_active(&channels, system_on) {
        return Ok((shared.to_string(), effective_sponsor_sni(sponsor_sni).to_string()));
    }
    if legacy_shared_active(&channels, system_on, shared) {
        let secret = ensure_direct_secret(pool, shared, &channels).await?;
        return Ok((secret, direct_sni.to_string()));
    }
    Ok((shared.to_string(), direct_sni.to_string()))
}

/// Secret only (kept for callers that do not build links).
pub async fn effective_secret(pool: &SqlitePool, user_id: i64, shared: &str)
    -> ApiResult<String>
{
    Ok(effective_link(pool, user_id, shared, "", "").await?.0)
}

/// True only when a sponsored channel can actually show: system on
/// and at least one enabled channel with a valid adtag. This drives
/// the telemt transport mode (see telemt_config_toml).
pub fn sponsor_active(channels: &[Channel], system_on: bool) -> bool {
    system_on && channels.iter()
        .any(|c| c.enabled && settings::valid_adtag(&c.adtag))
}

/// telemt config.toml for the sponsor/single instance: default
/// shared secret + one user per sponsor channel group, ad tags per
/// group. Bind is loopback-agnostic (0.0.0.0:port); the sync script /
/// nginx front decides exposure, exactly like the old mtg TOML. The
/// host-side port rewrite contract (public port -> loopback core
/// port) applies to THIS config only; see docs/PROTOCOLS.md.
///
/// Transport mode is automatic and honest about its cost:
/// middle-proxy (ME) mode is REQUIRED to present an adtag, but it
/// routes every byte through Telegram middle-end servers — an extra
/// hop with its own latency/throughput ceiling. Paying that cost
/// while no sponsor is active buys nothing, so with no active
/// adtag the core runs direct-DC mode (telemt docs: direct =
/// straight TCP to Telegram DCs, simple and fast; middle = required
/// for ad_tag/CDN). Saving the first valid adtag flips the config
/// to middle-proxy; removing/disabling the last one flips back.
/// The flip changes only this file: secrets, links and the
/// @MTProxybot registration (host:port + secret) are unaffected,
/// and the sync script restarts the core only when the file
/// actually changed. While a sponsor is active, non-sponsor users
/// additionally get the separate direct instance below, so only
/// sponsor traffic pays the ME hop.
pub fn telemt_config_toml(port: i64, shared_secret: &str, sni: &str,
                          host: &str, channels: &[Channel],
                          system_on: bool) -> String {
    telemt_config_toml_direct(port, shared_secret, sni, host, channels,
                              system_on, "")
}

/// Same, plus a dedicated non-sponsor "direct" secret (no adtag)
/// for opted-out users when a legacy channel reuses the shared
/// secret. In that case the legacy adtag is scoped to the default
/// user via [access.user_ad_tags] instead of the global ad_tag,
/// so direct users really see no sponsored channel. The direct
/// secret stays in this instance as a grace entry for pre-split
/// links; refreshed links route to the direct instance by SNI.
pub fn telemt_config_toml_direct(port: i64, shared_secret: &str, sni: &str,
                          host: &str, channels: &[Channel],
                          system_on: bool, direct_secret: &str) -> String {
    telemt_sponsor_config_toml(port, shared_secret, sni, host, channels,
                               system_on, direct_secret, 0)
}

/// Sponsor/single instance with the optional middle_proxy_pool_size
/// A/B knob (0 = omit). Emitted only in middle mode; upstream
/// (telemt docs/Config_params, CONFIG_PARAMS.en.md) documents it as
/// a non-enforcing compatibility input normalized to max(v,1) —
/// active ME writer targets come from the floor policy, so an A/B
/// may show no difference. Never present it as a speed guarantee.
pub fn telemt_sponsor_config_toml(port: i64, shared_secret: &str,
                          sni: &str, host: &str, channels: &[Channel],
                          system_on: bool, direct_secret: &str,
                          middle_pool_size: i64) -> String {
    let middle = sponsor_active(channels, system_on);
    let mut users: Vec<(String, String)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    if settings::valid_mtproto_secret(shared_secret) {
        users.push(("default".into(), shared_secret.to_ascii_lowercase()));
        seen.push(shared_secret.to_ascii_lowercase());
    }
    let direct = direct_secret.to_ascii_lowercase();
    let has_direct = settings::valid_mtproto_secret(&direct)
        && !direct.eq_ignore_ascii_case(shared_secret)
        && !channels.iter().any(|c| c.secret.eq_ignore_ascii_case(&direct));
    if has_direct {
        users.push(("direct".into(), direct.clone()));
        seen.push(direct);
    }
    let mut tags: Vec<(String, String)> = Vec::new();
    let mut global_tag = String::new();
    for c in channels {
        if !settings::valid_mtproto_secret(&c.secret) { continue; }
        let secret = c.secret.to_ascii_lowercase();
        // A group secret equal to the shared secret (legacy import)
        // is the same telemt user; its adtag becomes the global tag,
        // or is scoped to default when a direct secret exists.
        if seen.contains(&secret) {
            if system_on && c.enabled && settings::valid_adtag(&c.adtag) {
                if has_direct {
                    tags.push(("default".into(), c.adtag.to_ascii_lowercase()));
                } else {
                    global_tag = c.adtag.to_ascii_lowercase();
                }
            }
            continue;
        }
        seen.push(secret.clone());
        users.push((c.telemt_user(), secret));
        if system_on && c.enabled && settings::valid_adtag(&c.adtag) {
            tags.push((c.telemt_user(), c.adtag.to_ascii_lowercase()));
        }
    }
    build_telemt_toml(&TelemtToml {
        middle, pool_size: if middle { middle_pool_size } else { 0 },
        global_tag: &global_tag, host, public_port: port,
        listen_port: port, loopback_only: false,
        api_port: SPONSOR_API_PORT, sni, users: &users, tags: &tags,
        label: "sponsor/single instance",
    })
}

/// Direct (non-sponsor) instance: direct-DC only, no ad tags ever,
/// loopback-only listen on its own port, own FakeTLS SNI, own API
/// port. `public_port` is the shared front port links carry; the
/// core itself listens on `direct_port` behind nginx ssl_preread.
pub fn telemt_direct_config_toml(direct_port: i64, public_port: i64,
                          direct_secret: &str, direct_sni: &str,
                          host: &str) -> String {
    let users = if settings::valid_mtproto_secret(direct_secret) {
        vec![("direct".to_string(), direct_secret.to_ascii_lowercase())]
    } else { Vec::new() };
    build_telemt_toml(&TelemtToml {
        middle: false, pool_size: 0, global_tag: "", host,
        public_port, listen_port: direct_port, loopback_only: true,
        api_port: DIRECT_API_PORT, sni: direct_sni, users: &users,
        tags: &[], label: "direct (non-sponsor) instance",
    })
}

struct TelemtToml<'a> {
    middle: bool,
    pool_size: i64,
    global_tag: &'a str,
    host: &'a str,
    public_port: i64,
    listen_port: i64,
    loopback_only: bool,
    api_port: i64,
    sni: &'a str,
    users: &'a [(String, String)],
    tags: &'a [(String, String)],
    label: &'a str,
}

/// Overhead keys, verified against upstream telemt config reference
/// (docs/Config_params/CONFIG_PARAMS.en.md on telemt/telemt):
/// `beobachten` ([general], default true) keeps per-IP forensic
/// observation buckets and appends JA3/JA4 snapshots to a file —
/// pure overhead here, emitted false. `[general.telemetry]
/// me_level = "silent"` lowers ME telemetry verbosity; core/user
/// counters stay at their default (enabled) so the stats API keeps
/// working. No other tuning keys are emitted: unverified keys are
/// omitted rather than guessed.
fn build_telemt_toml(o: &TelemtToml) -> String {
    let mut out = format!(
        "# Azarakhsh MTProto (telemt) {} — generated by the panel, do not edit.\n\
         [general]\n{}{}use_middle_proxy = {}\n{}\
         fast_mode = true\nbeobachten = false\nlog_level = \"normal\"\n\n\
         [general.modes]\nclassic = false\nsecure = false\ntls = true\n\n\
         [general.telemetry]\nme_level = \"silent\"\n",
        o.label,
        if o.global_tag.is_empty() { String::new() }
            else { format!("ad_tag = \"{}\"\n", o.global_tag) },
        if o.pool_size > 0 {
            format!("middle_proxy_pool_size = {}\n", o.pool_size)
        } else { String::new() },
        o.middle,
        if o.middle { "middle_proxy_nat_probe = true\n" } else { "" });
    if !o.host.is_empty() {
        out.push_str(&format!(
            "\n[general.links]\nshow = \"*\"\npublic_host = \"{}\"\npublic_port = {}\n",
            o.host, o.public_port));
    }
    out.push_str(&format!(
        "\n[server]\nport = {}\n{}proxy_protocol = false\n\n\
         [server.api]\nenabled = true\nlisten = \"127.0.0.1:{}\"\n\
         whitelist = [\"127.0.0.1/32\", \"::1/128\"]\n\n\
         [server.conntrack_control]\ninline_conntrack_control = false\n\n\
         [censorship]\ntls_domain = \"{}\"\nmask = true\ntls_emulation = true\n",
        o.listen_port,
        if o.loopback_only {
            "listen_addr_ipv4 = \"127.0.0.1\"\nlisten_addr_ipv6 = \"::1\"\n"
        } else { "" },
        o.api_port,
        crate::protocols::effective_mtproto_sni(o.sni)));
    out.push_str("\n[access.users]\n");
    for (name, secret) in o.users {
        out.push_str(&format!("{name} = \"{secret}\"\n"));
    }
    if !o.tags.is_empty() {
        out.push_str("\n[access.user_ad_tags]\n");
        for (name, tag) in o.tags {
            out.push_str(&format!("{name} = \"{tag}\"\n"));
        }
    }
    out
}

pub async fn server_config(pool: &SqlitePool) -> ApiResult<Value> {
    ensure_legacy_import(pool).await?;
    let map = settings::get_all(pool).await;
    let ps = settings::protocol_settings(&map, "mtproto");
    // Must match the subscription tg:// link host exactly:
    // shared-front port -> front domain, else direct host IP.
    let host = protocols::mtproto_endpoint_host(
        &ps.host, map.get("host").map(|s| s.as_str()).unwrap_or(""),
        &crate::inbounds::effective_front_domain_from_map(&map),
        map.get("entry_public_ip").map(|s| s.as_str()).unwrap_or(""),
        ps.port, crate::inbounds::front_port());
    let channels = load_channels(pool).await?;
    let system_on = system_enabled(&map);
    let active = sponsor_active(&channels, system_on);
    let (direct_sni, sni_conflict) =
        effective_direct_sni(&ps.mtproto_direct_sni, &ps.sni);
    // Split instance preparation: whenever a sponsor is active the
    // direct instance is emitted (even with nobody opted out yet) so
    // a checkbox toggle works after refresh+sync. Legacy channel:
    // the direct secret is generated now, once, encrypted at rest.
    let direct_secret = if active {
        if legacy_shared_active(&channels, system_on, &ps.mtproto_secret) {
            ensure_direct_secret(pool, &ps.mtproto_secret, &channels).await?
        } else { ps.mtproto_secret.clone() }
    } else { stored_direct_secret(pool).await };
    // Grace entry in the sponsor instance only when it is a distinct
    // secret (legacy); the shared secret is already `default` there.
    let grace = if legacy_shared_active(&channels, system_on, &ps.mtproto_secret) {
        direct_secret.clone()
    } else { String::new() };
    let toml = telemt_sponsor_config_toml(ps.port, &ps.mtproto_secret,
        &ps.sni, &host, &channels, system_on, &grace,
        ps.mtproto_middle_pool_size);
    let direct_toml = if active {
        Some(telemt_direct_config_toml(ps.mtproto_direct_port, ps.port,
            &direct_secret, &direct_sni, &host))
    } else { None };
    let mut warnings: Vec<String> = Vec::new();
    if sni_conflict {
        warnings.push(format!(
            "proto_mtproto_direct_sni equals the sponsor SNI; direct \
             instance fell back to {direct_sni} so nginx can split them"));
    }
    if active && ps.mtproto_direct_port == ps.port {
        warnings.push(
            "proto_mtproto_direct_port equals port_mtproto; the direct \
             instance would collide with the front/sponsor listener"
                .to_string());
    }
    Ok(json!({
        "type": "mtproto", "tag": "mtproto-in", "listen": "::",
        "listen_port": ps.port, "engine": "telemt",
        "secret": protocols::mtproto_full_secret(&ps.mtproto_secret, &ps.sni),
        "sni": effective_sponsor_sni(&ps.sni), "host": host,
        "sponsor_system_enabled": system_on,
        "sponsor_active": active,
        // direct = fast path (no sponsor to show); middle = ME hop
        // required to present the adtag. Derived, never stored.
        // Kept for backward compat; with the split, non-sponsor
        // users are direct even while this reads "middle".
        "mtproto_mode": if active { "middle" } else { "direct" },
        "mtproto_split": active,
        "sponsor_sni": effective_sponsor_sni(&ps.sni),
        "direct_sni": direct_sni,
        "direct_port": ps.mtproto_direct_port,
        "direct_api_port": DIRECT_API_PORT,
        "sponsor_api_port": SPONSOR_API_PORT,
        "middle_proxy_pool_size": ps.mtproto_middle_pool_size,
        "warnings": warnings,
        "subscription_refresh_note": if active {
            "non-sponsor users must refresh their subscription to get \
             the direct-instance link (direct SNI); pre-split links \
             keep working via the sponsor instance until then"
        } else { "" },
        "sponsor_channels": channels.iter().map(|c| json!({
            "id": c.id, "username": c.username,
            "status": c.status(system_on),
            "apply_to_all": c.apply_to_all,
        })).collect::<Vec<_>>(),
        "telemt_config_toml": toml,
        // Legacy field name kept for older sync scripts; content is
        // now the telemt config (mtg v2 cannot do sponsored channels).
        "mtg_config_toml": toml,
        // Split direct instance; null when no sponsor is active
        // (single direct-DC instance as before). Sync removes/stops
        // the direct instance when this is null.
        "telemt_direct_config_toml": direct_toml,
        "instances": {
            "sponsor": {
                "mode": if active { "middle" } else { "direct" },
                "sni": effective_sponsor_sni(&ps.sni),
                "listen_port": ps.port, "public_port": ps.port,
                "api_port": SPONSOR_API_PORT,
                "config_toml": toml,
            },
            "direct": direct_toml.as_ref().map(|t| json!({
                "mode": "direct", "sni": direct_sni,
                "listen_port": ps.mtproto_direct_port,
                "public_port": ps.port, "api_port": DIRECT_API_PORT,
                "config_toml": t,
            })),
        },
    }))
}

// ---------- API ----------

#[derive(Deserialize, Default)]
pub struct ChannelInput {
    pub name: Option<String>,
    pub username: Option<String>,
    /// "" clears; omit keeps (update) / empty (create).
    pub adtag: Option<String>,
    /// Create only: optional operator-supplied 32-hex secret (e.g.
    /// from the in-panel hash generator). Omit/empty = panel
    /// generates one, exactly as before. Ignored on update (secret
    /// changes go through rotate-secret so the adtag is cleared).
    pub secret: Option<String>,
    pub enabled: Option<bool>,
    pub apply_to_all: Option<bool>,
}

/// Validate an operator-supplied channel secret: exactly 32 hex
/// chars, not all-zero, normalized to lowercase. Duplicate checks
/// against other channels / the shared secret happen in create().
pub fn validate_manual_secret(raw: &str) -> ApiResult<String> {
    let secret = raw.trim().to_ascii_lowercase();
    if !settings::valid_mtproto_secret(&secret) || secret.chars().all(|c| c == '0') {
        return Err(ApiError::bad(
            "secret must be exactly 32 hex chars (use the hash generator)"));
    }
    Ok(secret)
}

fn validate_input(name: &str, username_raw: &str, adtag: &str)
    -> ApiResult<(String, String)>
{
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad("channel name required (max 64 chars)"));
    }
    let username = if username_raw.trim().is_empty() { String::new() }
        else { normalize_username(username_raw).ok_or_else(||
            ApiError::bad("channel username must be a public @username or t.me link"))? };
    let adtag = adtag.trim().to_ascii_lowercase();
    if !adtag.is_empty() && !settings::valid_adtag(&adtag) {
        return Err(ApiError::bad("adtag must be 32 hex chars from @MTProxybot"));
    }
    Ok((username, adtag))
}

async fn channel_json(pool: &SqlitePool, c: &Channel, system_on: bool,
                      sni: &str, host: &str, port: i64) -> ApiResult<Value> {
    let assigned = sqlx::query(
        "SELECT u.id,u.username FROM sponsor_assignments a \
         JOIN users u ON u.id=a.user_id WHERE a.channel_id=? ORDER BY u.id")
        .bind(c.id).fetch_all(pool).await?;
    Ok(json!({
        "id": c.id, "name": c.name, "username": c.username,
        "link": if c.username.is_empty() { Value::Null }
                else { json!(format!("https://t.me/{}", c.username)) },
        "enabled": c.enabled, "apply_to_all": c.apply_to_all,
        "status": c.status(system_on),
        "adtag_configured": settings::valid_adtag(&c.adtag),
        "secret": c.secret,
        "full_secret": protocols::mtproto_full_secret(&c.secret, sni),
        "proxy_link": if host.is_empty() { Value::Null } else { json!(format!(
            "tg://proxy?server={host}&port={port}&secret={}",
            protocols::mtproto_full_secret(&c.secret, sni))) },
        "assigned_users": assigned.iter().map(|r| json!({
            "id": r.get::<i64, _>("id"), "username": r.get::<String, _>("username"),
        })).collect::<Vec<_>>(),
    }))
}

pub async fn list(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let pool = state.pool().await;
    ensure_legacy_import(&pool).await?;
    let map = settings::get_all(&pool).await;
    let ps = settings::protocol_settings(&map, "mtproto");
    let host = protocols::mtproto_endpoint_host(
        &ps.host, map.get("host").map(|s| s.as_str()).unwrap_or(""),
        &crate::inbounds::effective_front_domain_from_map(&map),
        map.get("entry_public_ip").map(|s| s.as_str()).unwrap_or(""),
        ps.port, crate::inbounds::front_port());
    let system_on = system_enabled(&map);
    let channels = load_channels(&pool).await?;
    let mut out = Vec::new();
    for c in &channels {
        out.push(channel_json(&pool, c, system_on, &ps.sni, &host, ps.port).await?);
    }
    let users = sqlx::query(
        "SELECT u.id,u.username,u.enabled,u.sponsor_enabled,a.channel_id FROM users u \
         LEFT JOIN sponsor_assignments a ON a.user_id=u.id ORDER BY u.id")
        .fetch_all(&pool).await?;
    Ok(Json(json!({
        "system_enabled": system_on,
        "mtproto": { "enabled": ps.enabled, "host": host, "port": ps.port,
                     "sni": effective_sponsor_sni(&ps.sni),
                     "mode": if sponsor_active(&channels, system_on)
                             { "middle" } else { "direct" },
                     "split": sponsor_active(&channels, system_on),
                     "direct_sni": effective_direct_sni(
                         &ps.mtproto_direct_sni, &ps.sni).0,
                     "direct_port": ps.mtproto_direct_port,
                     "default_secret_configured":
                         settings::valid_mtproto_secret(&ps.mtproto_secret) },
        "channels": out,
        "users": users.iter().map(|r| json!({
            "id": r.get::<i64, _>("id"), "username": r.get::<String, _>("username"),
            "enabled": r.get::<i64, _>("enabled") != 0,
            "sponsor_enabled": r.get::<i64, _>("sponsor_enabled") != 0,
            "channel_id": r.get::<Option<i64>, _>("channel_id"),
        })).collect::<Vec<_>>(),
    })))
}

pub async fn create(State(state): State<AppState>,
                    Json(input): Json<ChannelInput>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let name = input.name.unwrap_or_default();
    let (username, adtag) = validate_input(
        &name, &input.username.unwrap_or_default(),
        &input.adtag.unwrap_or_default())?;
    ensure_legacy_import(&pool).await?;
    let secret = match input.secret.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let secret = validate_manual_secret(raw)?;
            // A duplicate secret would merge two telemt groups into
            // one (and one @MTProxybot registration); the shared
            // default secret is reserved for non-sponsor users.
            let map = settings::get_all(&pool).await;
            let shared = settings::protocol_settings(&map, "mtproto").mtproto_secret;
            if secret == shared.to_ascii_lowercase()
                || load_channels(&pool).await?.iter()
                    .any(|c| c.secret.to_ascii_lowercase() == secret) {
                return Err(ApiError::bad(
                    "secret already in use by another channel or the default proxy"));
            }
            secret
        }
        _ => random_hex(16),
    };
    let at = now();
    let id = sqlx::query(
        "INSERT INTO sponsor_channels(name,username,secret_encrypted,adtag_encrypted,\
         enabled,apply_to_all,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind(name.trim()).bind(&username)
        .bind(secrets::encrypt_secret(&secret).map_err(ApiError::internal)?)
        .bind(secrets::encrypt_secret(&adtag).map_err(ApiError::internal)?)
        .bind(if input.enabled.unwrap_or(true) { 1 } else { 0 })
        .bind(if input.apply_to_all.unwrap_or(false) { 1 } else { 0 })
        .bind(at).bind(at).execute(&pool).await?.last_insert_rowid();
    crate::audit::log(&pool, None, "sponsor.channel_created", &format!("channel {id}"), "").await;
    Ok(Json(json!({ "id": id, "secret": secret })))
}

pub async fn update(State(state): State<AppState>, Path(id): Path<i64>,
                    Json(input): Json<ChannelInput>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    ensure_legacy_import(&pool).await?;
    let channels = load_channels(&pool).await?;
    let cur = channels.iter().find(|c| c.id == id)
        .ok_or_else(|| ApiError::not_found("sponsor channel not found"))?;
    let name = input.name.unwrap_or_else(|| cur.name.clone());
    let username_raw = input.username.unwrap_or_else(|| cur.username.clone());
    let adtag_raw = input.adtag.unwrap_or_else(|| cur.adtag.clone());
    let (username, adtag) = validate_input(&name, &username_raw, &adtag_raw)?;
    sqlx::query(
        "UPDATE sponsor_channels SET name=?,username=?,adtag_encrypted=?,enabled=?,\
         apply_to_all=?,updated_at=? WHERE id=?")
        .bind(name.trim()).bind(&username)
        .bind(secrets::encrypt_secret(&adtag).map_err(ApiError::internal)?)
        .bind(if input.enabled.unwrap_or(cur.enabled) { 1 } else { 0 })
        .bind(if input.apply_to_all.unwrap_or(cur.apply_to_all) { 1 } else { 0 })
        .bind(now()).bind(id).execute(&pool).await?;
    crate::audit::log(&pool, None, "sponsor.channel_updated", &format!("channel {id}"), "").await;
    Ok(Json(json!({ "updated": true })))
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    // Assignments cascade-delete: those users fall back to the default
    // secret on their next subscription refresh.
    let done = sqlx::query("DELETE FROM sponsor_channels WHERE id=?")
        .bind(id).execute(&pool).await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("sponsor channel not found"));
    }
    crate::audit::log(&pool, None, "sponsor.channel_deleted", &format!("channel {id}"), "").await;
    Ok(Json(json!({ "deleted": true })))
}

/// Rotate a channel secret. The old tg:// links stop working and the
/// @MTProxybot registration (bound to the old secret) no longer
/// matches, so the adtag is cleared: admin re-registers the new
/// secret in @MTProxybot and saves the new adtag.
pub async fn rotate_secret(State(state): State<AppState>, Path(id): Path<i64>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let secret = random_hex(16);
    let done = sqlx::query(
        "UPDATE sponsor_channels SET secret_encrypted=?,adtag_encrypted='',\
         updated_at=? WHERE id=?")
        .bind(secrets::encrypt_secret(&secret).map_err(ApiError::internal)?)
        .bind(now()).bind(id).execute(&pool).await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("sponsor channel not found"));
    }
    crate::audit::log(&pool, None, "sponsor.secret_rotated", &format!("channel {id}"), "").await;
    Ok(Json(json!({ "secret": secret, "adtag_cleared": true })))
}

#[derive(Deserialize, Default)]
pub struct AssignInput { pub user_ids: Vec<i64> }

/// Replace the explicit user assignment of one channel. Users listed
/// here move to this channel; users removed fall back to apply-to-all
/// or the default secret.
pub async fn set_assignments(State(state): State<AppState>, Path(id): Path<i64>,
                             Json(input): Json<AssignInput>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    let exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sponsor_channels WHERE id=?")
        .bind(id).fetch_one(&pool).await?;
    if exists == 0 { return Err(ApiError::not_found("sponsor channel not found")); }
    let mut tx = crate::begin_immediate(&pool).await?;
    sqlx::query("DELETE FROM sponsor_assignments WHERE channel_id=?")
        .bind(id).execute(&mut *tx).await?;
    let at = now();
    for uid in &input.user_ids {
        let user_exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE id=?")
            .bind(uid).fetch_one(&mut *tx).await?;
        if user_exists == 0 {
            return Err(ApiError::bad(format!("user {uid} not found")));
        }
        sqlx::query(
            "INSERT INTO sponsor_assignments(user_id,channel_id,created_at) \
             VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET channel_id=excluded.channel_id")
            .bind(uid).bind(id).bind(at).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    crate::audit::log(&pool, None, "sponsor.assignments_updated",
                      &format!("channel {id}"), &format!("{} users", input.user_ids.len())).await;
    Ok(Json(json!({ "assigned": input.user_ids.len() })))
}

// ---------- MTProto group stats (telemt control API) ----------
//
// Paths verified for telemt 3.5.17 from its own /v1/capabilities
// listing (upstream issue telemt/telemt#980, software_version
// 3.5.17): GET /v1/stats/summary and GET /v1/users (alias
// /v1/stats/users). Response FIELD names are best-effort: only an
// allowlist of numeric counters is copied out, so secrets/links/IPs
// from /v1/users can never leak through this endpoint, and an
// unrecognized shape reports unavailable instead of fake numbers.
// Live field verification on the deploy host is still required.
//
// Honest scope: telemt counts per secret GROUP (default/direct/
// sponsor_<id>), never per panel user. MTProto traffic is not
// counted toward user volume, and disabling/expiring a panel user
// does NOT revoke MTProto access (shared group secrets).

const STATS_SUMMARY_KEYS: &[&str] = &[
    "uptime_secs", "uptime_seconds", "current_connections",
    "active_connections", "total_connections", "connects_all",
    "connects_bad", "current_connections_direct",
    "current_connections_me", "total_octets",
    "octets_from_client", "octets_to_client",
];
const STATS_GROUP_KEYS: &[&str] = &[
    "current_connections", "active_connections", "total_octets",
    "active_unique_ips", "connects", "total_connections",
    "octets_from_client", "octets_to_client",
];

fn numeric_fields(obj: &Value, keys: &[&str]) -> Value {
    let mut out = serde_json::Map::new();
    // telemt wraps payloads in {"ok":true,"data":...}; accept both.
    let src = obj.get("data").unwrap_or(obj);
    if let Some(map) = src.as_object() {
        for k in keys {
            if let Some(v) = map.get(*k).filter(|v| v.is_number()) {
                out.insert(k.to_string(), v.clone());
            }
        }
    }
    Value::Object(out)
}

fn group_stats(obj: &Value) -> Vec<Value> {
    let src = obj.get("data").unwrap_or(obj);
    let Some(items) = src.as_array() else { return Vec::new() };
    items.iter().filter_map(|item| {
        let name = item.get("username").or_else(|| item.get("name"))
            .and_then(|v| v.as_str())?;
        // Group names only (default/direct/sponsor_<id> shape);
        // anything else is dropped rather than echoed.
        if name.is_empty() || name.len() > 64
            || !name.chars().all(|c| c.is_ascii_alphanumeric()
                || c == '_' || c == '-') {
            return None;
        }
        let mut row = numeric_fields(item, STATS_GROUP_KEYS);
        row["group"] = json!(name);
        Some(row)
    }).collect()
}

async fn fetch_instance_stats(client: &reqwest::Client, base: &str,
                              api_port: i64) -> Value {
    let get = |path: &str| {
        let url = format!("{base}{path}");
        let client = client.clone();
        async move {
            let resp = client.get(&url).send().await.ok()?;
            if !resp.status().is_success() { return None; }
            resp.json::<Value>().await.ok()
        }
    };
    let (summary, users) = tokio::join!(
        get("/v1/stats/summary"), get("/v1/users"));
    let summary = summary.map(|v| numeric_fields(&v, STATS_SUMMARY_KEYS))
        .unwrap_or_else(|| json!({}));
    let groups = users.as_ref().map(group_stats).unwrap_or_default();
    let available = !summary.as_object().is_some_and(|m| m.is_empty())
        || groups.iter().any(|g| g.as_object()
            .is_some_and(|m| m.len() > 1));
    json!({
        "available": available,
        "api_port": api_port,
        "summary": summary,
        "groups": groups,
        "reason": if available { "" } else {
            "telemt API unreachable or unrecognized response shape" },
    })
}

/// GET /api/sponsor-channels/mtproto-stats — owner/admin only (the
/// sponsor-channels prefix is owner/admin in auth::authorize).
/// Short timeout, graceful unavailable, never fake numbers.
pub async fn mtproto_stats(State(state): State<AppState>)
    -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    ensure_legacy_import(&pool).await?;
    let map = settings::get_all(&pool).await;
    let ps = settings::protocol_settings(&map, "mtproto");
    let channels = load_channels(&pool).await?;
    let split = sponsor_active(&channels, system_enabled(&map));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(1500))
        .build().map_err(|e| ApiError::internal(e.to_string()))?;
    let sponsor_base = std::env::var("VIREON_TELEMT_API_URL")
        .unwrap_or_else(|_| format!("http://127.0.0.1:{SPONSOR_API_PORT}"));
    let direct_base = std::env::var("VIREON_TELEMT_DIRECT_API_URL")
        .unwrap_or_else(|_| format!("http://127.0.0.1:{DIRECT_API_PORT}"));
    let sponsor = fetch_instance_stats(&client, &sponsor_base,
                                       SPONSOR_API_PORT).await;
    let direct = if split {
        Some(fetch_instance_stats(&client, &direct_base,
                                  DIRECT_API_PORT).await)
    } else { None };
    let available = sponsor["available"].as_bool().unwrap_or(false)
        || direct.as_ref().and_then(|d| d["available"].as_bool())
            .unwrap_or(false);
    Ok(Json(json!({
        "available": available,
        "mtproto_enabled": ps.enabled,
        "split": split,
        "instances": { "sponsor": sponsor, "direct": direct },
        "group_counted_only": true,
        "per_user_volume_counted": false,
        "disable_expiry_revokes_mtproto": false,
        "note": "group-level counters from the telemt loopback API                  (/v1/stats/summary, /v1/users; paths verified for                  3.5.17, field names best-effort — verify live).                  Not per-user volume; disabling/expiring a user                  does not revoke MTProto (shared group secrets).",
    })))
}

#[derive(Deserialize, Default)]
pub struct SystemInput { pub enabled: bool }

pub async fn set_system(State(state): State<AppState>,
                        Json(input): Json<SystemInput>) -> ApiResult<Json<Value>>
{
    let pool = state.pool().await;
    sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(SYSTEM_KEY).bind(if input.enabled { "1" } else { "0" })
        .execute(&pool).await?;
    crate::audit::log(&pool, None, "sponsor.system_toggled", "",
                      if input.enabled { "on" } else { "off" }).await;
    Ok(Json(json!({ "system_enabled": input.enabled })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_normalization() {
        assert_eq!(normalize_username("@MyChannel").as_deref(), Some("mychannel"));
        assert_eq!(normalize_username("https://t.me/My_Channel1").as_deref(),
                   Some("my_channel1"));
        assert_eq!(normalize_username("t.me/abcde/").as_deref(), Some("abcde"));
        assert_eq!(normalize_username("@ab"), None);
        assert_eq!(normalize_username("https://t.me/+invitehash"), None);
        assert_eq!(normalize_username("bad-name!"), None);
        assert_eq!(normalize_username("1channel"), None);
    }

    #[test]
    fn manual_secret_validation() {
        assert_eq!(validate_manual_secret(&"AB".repeat(16)).unwrap(),
                   "ab".repeat(16));
        assert!(validate_manual_secret("abc").is_err());
        assert!(validate_manual_secret(&"zz".repeat(16)).is_err());
        assert!(validate_manual_secret(&"0".repeat(32)).is_err());
        assert!(validate_manual_secret(&"a".repeat(33)).is_err());
    }

    #[test]
    fn telemt_toml_groups_and_tags() {
        let shared = "00".repeat(16);
        let ch = Channel { id: 3, name: "x".into(), username: "mychannel".into(),
            secret: "11".repeat(16), adtag: "ab".repeat(16),
            enabled: true, apply_to_all: false };
        let incomplete = Channel { id: 4, adtag: String::new(), ..ch.clone() };
        let toml = telemt_config_toml(25235, &shared, "dl.google.com",
                                      "front.example.com",
                                      &[ch, incomplete.clone()], true);
        assert!(toml.contains("use_middle_proxy = true"));
        assert!(toml.contains(&format!("default = \"{shared}\"")));
        assert!(toml.contains(&format!("sponsor_3 = \"{}\"", "11".repeat(16))));
        assert!(toml.contains("[access.user_ad_tags]"));
        assert!(toml.contains(&format!("sponsor_3 = \"{}\"", "ab".repeat(16))));
        // Incomplete channel: secret served, no tag line for it.
        assert!(!toml.contains("sponsor_4 = \"ab"));
        // No active adtag anywhere: direct-DC fast path, no ME hop.
        let direct = telemt_config_toml(25235, &shared, "dl.google.com",
                                        "", &[incomplete.clone()], true);
        assert!(direct.contains("use_middle_proxy = false"), "{direct}");
        assert!(direct.contains("fast_mode = true"), "{direct}");
        assert!(!direct.contains("middle_proxy_nat_probe"), "{direct}");
        assert!(!direct.contains("user_ad_tags"), "{direct}");
        // System off: no tags at all, and direct mode even with a
        // stored adtag (nothing can show while the system is off).
        let off = telemt_config_toml(25235, &shared, "dl.google.com", "",
            &[Channel { id: 3, name: "x".into(), username: String::new(),
                        secret: "11".repeat(16), adtag: "ab".repeat(16),
                        enabled: true, apply_to_all: true }], false);
        assert!(!off.contains("user_ad_tags"));
        assert!(off.contains("use_middle_proxy = false"), "{off}");
    }

    #[test]
    fn direct_sni_defaults_distinct_and_conflict_falls_back() {
        assert_eq!(effective_direct_sni("", "dl.google.com"),
                   ("www.google.com".into(), false));
        assert_eq!(effective_direct_sni("", "www.google.com"),
                   ("dl.google.com".into(), false));
        assert_eq!(effective_direct_sni("", ""),
                   ("www.google.com".into(), false));
        assert_eq!(effective_direct_sni("cdn.example.com", "dl.google.com"),
                   ("cdn.example.com".into(), false));
        assert_eq!(effective_direct_sni("DL.GOOGLE.COM", "dl.google.com"),
                   ("www.google.com".into(), true));
    }

    #[test]
    fn telemt_direct_instance_toml_is_direct_only() {
        let secret = "22".repeat(16);
        let toml = telemt_direct_config_toml(10005, 25235, &secret,
            "www.google.com", "front.example.com");
        assert!(toml.contains("use_middle_proxy = false"), "{toml}");
        assert!(!toml.contains("ad_tag"), "{toml}");
        assert!(!toml.contains("middle_proxy_nat_probe"), "{toml}");
        assert!(!toml.contains("middle_proxy_pool_size"), "{toml}");
        assert!(toml.contains("port = 10005"), "{toml}");
        assert!(toml.contains("public_port = 25235"), "{toml}");
        assert!(toml.contains("listen_addr_ipv4 = \"127.0.0.1\""), "{toml}");
        assert!(toml.contains("listen = \"127.0.0.1:9092\""), "{toml}");
        assert!(toml.contains("tls_domain = \"www.google.com\""), "{toml}");
        assert!(toml.contains(&format!("direct = \"{secret}\"")), "{toml}");
        // Verified overhead keys only.
        assert!(toml.contains("beobachten = false"), "{toml}");
        assert!(toml.contains("me_level = \"silent\""), "{toml}");
    }

    #[test]
    fn telemt_pool_size_only_in_middle_mode() {
        let shared = "00".repeat(16);
        let ch = Channel { id: 3, name: "x".into(), username: "mychannel".into(),
            secret: "11".repeat(16), adtag: "ab".repeat(16),
            enabled: true, apply_to_all: true };
        let middle = telemt_sponsor_config_toml(25235, &shared,
            "dl.google.com", "", &[ch.clone()], true, "", 4);
        assert!(middle.contains("middle_proxy_pool_size = 4"), "{middle}");
        let omitted = telemt_sponsor_config_toml(25235, &shared,
            "dl.google.com", "", &[ch.clone()], true, "", 0);
        assert!(!omitted.contains("middle_proxy_pool_size"), "{omitted}");
        // No sponsor active: direct mode, pool knob never emitted.
        let direct = telemt_sponsor_config_toml(25235, &shared,
            "dl.google.com", "", &[ch], false, "", 4);
        assert!(direct.contains("use_middle_proxy = false"), "{direct}");
        assert!(!direct.contains("middle_proxy_pool_size"), "{direct}");
        assert!(direct.contains("beobachten = false"), "{direct}");
    }

    #[test]
    fn stats_parser_allowlist_never_leaks_secrets() {
        let users = json!({"ok": true, "data": [
            {"username": "sponsor_3", "current_connections": 2,
             "total_octets": 12345, "secret": "ab".repeat(16),
             "links": {"tls": ["tg://proxy?secret=x"]},
             "active_unique_ips_list": ["203.0.113.9"]},
            {"username": "bad name!", "current_connections": 9},
        ]});
        let groups = group_stats(&users);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["group"], "sponsor_3");
        assert_eq!(groups[0]["current_connections"], 2);
        let text = groups[0].to_string();
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains("203.0.113"), "{text}");
        let summary = numeric_fields(
            &json!({"data": {"uptime_secs": 60, "ad_tag": "x"}}),
            STATS_SUMMARY_KEYS);
        assert_eq!(summary["uptime_secs"], 60);
        assert!(summary.get("ad_tag").is_none());
        assert!(group_stats(&json!({"nope": 1})).is_empty());
    }

    #[test]
    fn telemt_toml_direct_secret_scopes_legacy_tag() {
        // Legacy channel reuses the shared secret; opted-out users
        // get a direct secret and the adtag must scope to default.
        let shared = "00".repeat(16);
        let legacy = Channel { id: 1, name: "x".into(),
            username: "mychannel".into(), secret: shared.clone(),
            adtag: "ab".repeat(16), enabled: true, apply_to_all: true };
        let direct = "22".repeat(16);
        let toml = telemt_config_toml_direct(25235, &shared,
            "dl.google.com", "", &[legacy.clone()], true, &direct);
        assert!(toml.contains(&format!("direct = \"{direct}\"")), "{toml}");
        assert!(!toml.contains("ad_tag ="), "global tag leaks: {toml}");
        assert!(toml.contains("[access.user_ad_tags]"), "{toml}");
        assert!(toml.contains(&format!("default = \"{}\"", "ab".repeat(16))),
            "{toml}");
        // No direct secret: legacy global ad_tag shape unchanged.
        let plain = telemt_config_toml(25235, &shared, "dl.google.com",
                                       "", &[legacy], true);
        assert!(plain.contains(&format!("ad_tag = \"{}\"", "ab".repeat(16))));
        assert!(!plain.contains("direct ="));
    }
}
