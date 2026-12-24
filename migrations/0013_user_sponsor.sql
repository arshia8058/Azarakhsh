-- Per-user sponsored-channel opt-in for the MTProto proxy.
-- 1 (default) preserves existing behaviour: the user gets the
-- sponsor-channel secret when a channel is assigned to them or
-- applies to all. 0 opts the user out: their tg:// link always
-- carries a non-sponsor secret, even under apply-to-all or an
-- explicit assignment (the per-user flag wins).
ALTER TABLE users ADD COLUMN sponsor_enabled INTEGER NOT NULL DEFAULT 1;
