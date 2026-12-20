-- Stages 5-8: persistent login attempts, session metadata, backup kind.
-- Additive only. Scheduled-backup / notification / retention settings live
-- in the settings table (seeded by ensure_defaults).
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    success INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user_ip_time
    ON login_attempts(username, ip, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_created ON login_attempts(created_at DESC);

ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER;

ALTER TABLE backups ADD COLUMN kind TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE backups ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_backups_kind_created ON backups(kind, created_at DESC, id DESC);
