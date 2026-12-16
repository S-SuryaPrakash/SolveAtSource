-- Signs a user out everywhere when their password changes. Every access token carries the account's
-- session version; raising it on a password change or reset makes all earlier tokens invalid on their
-- next use, instead of letting a possibly stolen token live until it expires.
ALTER TABLE users ADD COLUMN session_version BIGINT NOT NULL DEFAULT 0;
