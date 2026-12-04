-- INCIDENT_MANAGER supervises incidents (assign, reassign, update any) without user administration.
ALTER TABLE users DROP CONSTRAINT chk_users_role;

ALTER TABLE users
    ADD CONSTRAINT chk_users_role CHECK (role IN ('ADMIN', 'INCIDENT_MANAGER', 'AGENT', 'VIEWER'));
