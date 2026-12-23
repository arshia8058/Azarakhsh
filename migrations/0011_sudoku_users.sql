-- Sudoku users are SEPARATE from main panel users (Arshia's order):
-- own table, own keys, own subscription tokens. Nothing here
-- references users(id); deleting a main user never touches these.
CREATE TABLE IF NOT EXISTS sudoku_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_encrypted TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    token_encrypted TEXT NOT NULL DEFAULT '',
    volume_limit_bytes INTEGER NOT NULL DEFAULT 0,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sudoku_users_name_nocase
    ON sudoku_users(name COLLATE NOCASE);
