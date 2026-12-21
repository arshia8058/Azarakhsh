-- Per-user upload/download speed limits (kbit/s, 0 = unlimited).
-- Stored as integer kbps so fractional Mbps from the UI (e.g. 0.5)
-- round-trips exactly. Enforcement is agent-side (see
-- docs/TELEMETRY.md "Speed limits"); the panel never claims a limit
-- is active unless the agent reports it enforced.
ALTER TABLE users ADD COLUMN speed_limit_up_kbps INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN speed_limit_down_kbps INTEGER NOT NULL DEFAULT 0;
