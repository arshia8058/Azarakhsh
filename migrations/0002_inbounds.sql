-- Professional-panel style inbounds (multiple per protocol/transport).
CREATE TABLE IF NOT EXISTS inbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tag TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL,
    transport TEXT NOT NULL DEFAULT 'tcp',
    security TEXT NOT NULL DEFAULT 'tls',
    port INTEGER NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    sni TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    extra_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inbounds_enabled ON inbounds(enabled);
