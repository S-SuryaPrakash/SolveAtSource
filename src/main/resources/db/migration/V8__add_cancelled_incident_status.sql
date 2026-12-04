-- CANCELLED retires duplicate, mistaken, or test incidents without deleting the record.
ALTER TABLE incidents DROP CONSTRAINT chk_incidents_status;

ALTER TABLE incidents
    ADD CONSTRAINT chk_incidents_status
    CHECK (status IN ('NEW', 'WORK_IN_PROGRESS', 'SOLUTION_PROPOSED', 'CLOSED', 'CANCELLED'));
