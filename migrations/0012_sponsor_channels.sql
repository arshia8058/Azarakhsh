-- Telegram Sponsored Channel (MTProto): multiple sponsor channels,
-- each with its OWN proxy secret + @MTProxybot adtag. The channel is
-- NOT encoded in the secret: Telegram binds channel<->adtag in
-- @MTProxybot, and the core (telemt, middle-proxy mode) presents the
-- adtag per secret group. Users are assigned to at most one channel;
-- a channel may instead apply to all MTProto users by default.
-- Secrets/adtag are stored encrypted at rest like other credentials.
CREATE TABLE IF NOT EXISTS sponsor_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    secret_encrypted TEXT NOT NULL,
    adtag_encrypted TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    apply_to_all INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sponsor_assignments (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    channel_id INTEGER NOT NULL REFERENCES sponsor_channels(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sponsor_assignments_channel
    ON sponsor_assignments(channel_id);
