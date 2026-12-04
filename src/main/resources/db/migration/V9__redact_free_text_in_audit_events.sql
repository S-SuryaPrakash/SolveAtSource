-- Incident titles and descriptions are free text that may contain secrets or personal data, and
-- audit rows cannot be edited, so the audit log must never hold them (otherwise purging an incident
-- could not remove them). The application now records only {"redacted": true, "length": n}; this
-- one-off migration converts rows written before that change to the same form.
--
-- The append-only trigger is suspended only for the duration of this migration, by the schema owner.

CREATE FUNCTION redact_audit_text(value JSONB) RETURNS JSONB
    LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
               WHEN jsonb_typeof(value) = 'string'
                   THEN jsonb_build_object('redacted', TRUE, 'length', char_length(value #>> '{}'))
               ELSE value
           END
$$;

ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only;

UPDATE audit_events
SET details = details
    || CASE WHEN details -> 'title' IS NOT NULL
            THEN jsonb_build_object('title', redact_audit_text(details -> 'title'))
            ELSE '{}'::JSONB END
    || CASE WHEN details -> 'description' IS NOT NULL
            THEN jsonb_build_object('description', redact_audit_text(details -> 'description'))
            ELSE '{}'::JSONB END
WHERE entity_type = 'INCIDENT'
  AND details IS NOT NULL;

UPDATE audit_events
SET changes = changes
    || CASE WHEN changes -> 'title' IS NOT NULL
            THEN jsonb_build_object('title', jsonb_build_object(
                    'from', redact_audit_text(changes -> 'title' -> 'from'),
                    'to', redact_audit_text(changes -> 'title' -> 'to')))
            ELSE '{}'::JSONB END
    || CASE WHEN changes -> 'description' IS NOT NULL
            THEN jsonb_build_object('description', jsonb_build_object(
                    'from', redact_audit_text(changes -> 'description' -> 'from'),
                    'to', redact_audit_text(changes -> 'description' -> 'to')))
            ELSE '{}'::JSONB END
WHERE entity_type = 'INCIDENT'
  AND changes IS NOT NULL;

ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only;

DROP FUNCTION redact_audit_text(JSONB);
