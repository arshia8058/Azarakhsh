-- Stage 1: RBAC + operators. Stage 2: user lifecycle.
-- Additive only: existing admins become owners, existing users are
-- attributed to the first (oldest) admin account.
ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'owner';
ALTER TABLE admins ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE admins ADD COLUMN quota_volume_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN quota_users INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN credit_expires_at INTEGER;
ALTER TABLE admins ADD COLUMN created_by INTEGER REFERENCES admins(id) ON DELETE SET NULL;

ALTER TABLE users ADD COLUMN owner_admin_id INTEGER REFERENCES admins(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN start_at INTEGER;
ALTER TABLE users ADD COLUMN device_limit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN expiry_message TEXT NOT NULL DEFAULT '';

UPDATE users SET owner_admin_id = (SELECT MIN(id) FROM admins)
WHERE owner_admin_id IS NULL;

-- Per-user change log. username/actor are snapshots so history survives
-- user deletion (user_id goes NULL) and operator deletion.
CREATE TABLE IF NOT EXISTS user_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username TEXT NOT NULL DEFAULT '',
    actor_admin_id INTEGER,
    actor_username TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_owner ON users(owner_admin_id);
CREATE INDEX IF NOT EXISTS idx_admins_role ON admins(role);
CREATE INDEX IF NOT EXISTS idx_user_events_user ON user_events(user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_user_events_created ON user_events(created_at DESC);
