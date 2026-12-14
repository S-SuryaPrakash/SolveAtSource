-- Store incident and user timestamps as absolute instants (TIMESTAMPTZ), as audit_events.occurred_at
-- already is. A plain TIMESTAMP records a wall-clock time without saying which zone it is in, so the
-- same moment was stored differently by servers running in different zones.
--
-- Existing values were written as UTC wall-clock times (the application container and the database
-- both run in UTC), so they are read as UTC here and keep exactly the moment they always meant. If a
-- database was instead populated by an application running in another zone, change 'UTC' below to
-- that zone before this migration first runs against it.
ALTER TABLE incidents
    ALTER COLUMN created_at TYPE TIMESTAMP(6) WITH TIME ZONE USING created_at AT TIME ZONE 'UTC',
    ALTER COLUMN updated_at TYPE TIMESTAMP(6) WITH TIME ZONE USING updated_at AT TIME ZONE 'UTC';

ALTER TABLE users
    ALTER COLUMN created_at TYPE TIMESTAMP(6) WITH TIME ZONE USING created_at AT TIME ZONE 'UTC',
    ALTER COLUMN updated_at TYPE TIMESTAMP(6) WITH TIME ZONE USING updated_at AT TIME ZONE 'UTC';
