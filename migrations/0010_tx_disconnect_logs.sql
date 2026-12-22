-- Concurrency / disconnect / structured-log hardening.
-- Additive except the deterministic rename of pre-existing
-- case-insensitive username duplicates (later rows get a -dup<id>
-- suffix so no account/user data is lost) before the unique indexes.

UPDATE users
SET username = substr(username, 1, 48) || '-dup' || id
WHERE EXISTS (
    SELECT 1 FROM users earlier
    WHERE earlier.id < users.id
      AND lower(earlier.username) = lower(users.username)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase
    ON users(username COLLATE NOCASE);

UPDATE admins
SET username = substr(username, 1, 48) || '-dup' || id
WHERE EXISTS (
    SELECT 1 FROM admins earlier
    WHERE earlier.id < admins.id
      AND lower(earlier.username) = lower(admins.username)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_username_nocase
    ON admins(username COLLATE NOCASE);

-- Disconnect lifecycle on the connection row itself:
--   none -> pending -> acked   (agent closed it / reported ended)
--                   -> failed  (agent reported it could not close it;
--                               stays in the disconnect list for retry)
-- status keeps its legacy values (active/disconnect_requested/ended)
-- for compatibility; disconnect_status is the authoritative lifecycle.
ALTER TABLE connections ADD COLUMN disconnect_status TEXT NOT NULL DEFAULT 'none';
ALTER TABLE connections ADD COLUMN disconnect_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE connections ADD COLUMN disconnect_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN disconnect_last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE connections ADD COLUMN disconnect_acked_at INTEGER;
ALTER TABLE connections ADD COLUMN disconnect_failed_at INTEGER;
-- Tombstone marker: the owning user was deleted while this connection
-- was live. The row (username snapshot) is retained until the agent
-- acks the disconnect, so the core can still be told to close it.
ALTER TABLE connections ADD COLUMN tombstone INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN user_deleted_at INTEGER;
-- Owning panel account snapshot, so operator scoping still works for
-- tombstoned connections after the user row is gone.
ALTER TABLE connections ADD COLUMN owner_admin_id INTEGER;
UPDATE connections SET owner_admin_id =
    (SELECT owner_admin_id FROM users WHERE users.id = connections.user_id)
WHERE user_id IS NOT NULL;

UPDATE connections
SET disconnect_status = 'pending', disconnect_reason = 'admin_requested'
WHERE disconnect_requested_at IS NOT NULL AND ended_at IS NULL;
UPDATE connections
SET disconnect_status = 'acked',
    disconnect_acked_at = COALESCE(disconnect_acked_at, ended_at)
WHERE disconnect_requested_at IS NOT NULL AND ended_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_connections_disconnect_status
    ON connections(disconnect_status, ended_at);
CREATE INDEX IF NOT EXISTS idx_connections_tombstone
    ON connections(tombstone, disconnect_status);

-- Deleted-user tombstones, retained until the agent acks (explicitly
-- by username, or implicitly when every live connection of the user
-- has been acked/ended). Lets the panel keep telling the core "this
-- user is gone, close/block them" after the user row is deleted.
CREATE TABLE IF NOT EXISTS user_tombstones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    deleted_user_id INTEGER,
    deleted_at INTEGER NOT NULL,
    acked_at INTEGER,
    status TEXT NOT NULL DEFAULT 'pending'
);
CREATE INDEX IF NOT EXISTS idx_user_tombstones_status
    ON user_tombstones(status, deleted_at);
CREATE INDEX IF NOT EXISTS idx_user_tombstones_username
    ON user_tombstones(username COLLATE NOCASE, status);

-- Agent report idempotency: a report_id is applied at most once.
-- Replaying the same id with the same payload returns the stored
-- outcome (duplicate=true) without re-applying byte deltas; the same
-- id with a different payload is a 409 conflict.
CREATE TABLE IF NOT EXISTS telemetry_reports (
    kind TEXT NOT NULL,
    report_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    accepted INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    response_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (kind, report_id)
);
CREATE INDEX IF NOT EXISTS idx_telemetry_reports_created
    ON telemetry_reports(created_at);

-- Structured application log (INFO/WARN/ERROR/CRITICAL) with
-- protocol/user/service dimensions for filtering. Request logs,
-- auth/quota/disconnect/telegram events land here; secrets are
-- redacted before insert (see audit::redact_secrets).
CREATE TABLE IF NOT EXISTS app_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    level TEXT NOT NULL,
    service TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    event TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    status INTEGER,
    duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_app_logs_created ON app_logs(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_app_logs_level ON app_logs(level, id DESC);
CREATE INDEX IF NOT EXISTS idx_app_logs_service ON app_logs(service, id DESC);
CREATE INDEX IF NOT EXISTS idx_app_logs_protocol ON app_logs(protocol, id DESC);
CREATE INDEX IF NOT EXISTS idx_app_logs_username ON app_logs(username COLLATE NOCASE, id DESC);
