-- Subscription token reveal: keep an encrypted copy of the current
-- token next to its hash so the panel can show the existing link/QR
-- without forcing a rotate (which invalidated the user's old link).
-- Encrypted with the server secret key when configured (same scheme
-- as user credentials); legacy rows stay NULL until next rotate.
ALTER TABLE subscriptions ADD COLUMN token_encrypted TEXT;
