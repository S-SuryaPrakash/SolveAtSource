-- Least privilege for the runtime database account (see docker/postgres/init/10-create-app-roles.sh).
-- Default privileges give the application account full DML on new tables; the audit log must be
-- insert-only for it, and Flyway's history table is none of its business. This is a no-op where the
-- application and migrations share one account (for example, in tests).
DO $$
DECLARE
    grantee_name TEXT;
BEGIN
    FOR grantee_name IN
        SELECT DISTINCT r.rolname
        FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        JOIN pg_roles r ON r.oid = acl.grantee
        WHERE c.oid = 'audit_events'::regclass
          AND acl.privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE')
          AND r.rolname <> current_user
    LOOP
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM %I', grantee_name);
    END LOOP;

    IF to_regclass('flyway_schema_history') IS NOT NULL THEN
        FOR grantee_name IN
            SELECT DISTINCT r.rolname
            FROM pg_class c
            CROSS JOIN LATERAL aclexplode(c.relacl) acl
            JOIN pg_roles r ON r.oid = acl.grantee
            WHERE c.oid = 'flyway_schema_history'::regclass
              AND r.rolname <> current_user
        LOOP
            EXECUTE format('REVOKE ALL ON flyway_schema_history FROM %I', grantee_name);
        END LOOP;
    END IF;
END;
$$;
