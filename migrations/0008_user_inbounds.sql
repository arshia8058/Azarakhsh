-- Per-user inbound selection. No rows for a user = all enabled
-- inbounds (legacy/default behaviour); rows = exactly those inbounds
-- appear in the user's subscription and core config.
CREATE TABLE IF NOT EXISTS user_inbounds (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, inbound_id)
);
CREATE INDEX IF NOT EXISTS idx_user_inbounds_inbound ON user_inbounds(inbound_id);
