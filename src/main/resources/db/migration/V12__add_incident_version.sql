-- Optimistic locking: a counter that goes up on every change to an incident. Clients send back the
-- version they read (If-Match), so an edit based on an out-of-date copy is refused instead of
-- silently overwriting someone else's change. Existing incidents start at version 0.
ALTER TABLE incidents ADD COLUMN version BIGINT NOT NULL DEFAULT 0;
