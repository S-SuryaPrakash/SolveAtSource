#!/bin/sh
# Creates the two least-privilege database accounts ResolveX uses instead of the superuser:
#
#   DB_MIGRATION_USER  Owns the schema and runs Flyway migrations. Used only while migrating.
#   DB_APP_USER        Used by the running application. Reads and writes incidents and users, but
#                      may only INSERT and SELECT audit events. Because it does not own
#                      audit_events, it cannot disable the append-only triggers either.
#
# The official postgres image runs this automatically on a fresh data volume. It is idempotent, so
# it can also be run against an existing database (see README section 10.2):
#   docker compose exec postgres sh /docker-entrypoint-initdb.d/10-create-app-roles.sh
set -eu

: "${DB_MIGRATION_USER:?DB_MIGRATION_USER must be set}"
: "${DB_MIGRATION_PASSWORD:?DB_MIGRATION_PASSWORD must be set}"
: "${DB_APP_USER:?DB_APP_USER must be set}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v db="$POSTGRES_DB" \
    -v owner="$DB_MIGRATION_USER" -v owner_password="$DB_MIGRATION_PASSWORD" \
    -v app="$DB_APP_USER" -v app_password="$DB_APP_PASSWORD" <<'SQL'
-- Accounts: no superuser, database-creation, or role-management rights.
SELECT format('CREATE ROLE %I', :'owner') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'owner') \gexec
SELECT format('CREATE ROLE %I', :'app') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app') \gexec
ALTER ROLE :"owner" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_password';
ALTER ROLE :"app" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';

GRANT CONNECT ON DATABASE :"db" TO :"owner", :"app";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO :"owner";
GRANT USAGE ON SCHEMA public TO :"app";

-- Existing databases: hand objects created by the superuser over to the migration owner.
-- (ALTER TABLE also moves the table's identity sequences and triggers.)
SELECT format('ALTER TABLE public.%I OWNER TO %I', tablename, :'owner')
FROM pg_tables WHERE schemaname = 'public' AND tableowner <> :'owner' \gexec
SELECT format('ALTER SEQUENCE public.%I OWNER TO %I', sequencename, :'owner')
FROM pg_sequences WHERE schemaname = 'public' AND sequenceowner <> :'owner' \gexec
SELECT format('ALTER FUNCTION public.%I(%s) OWNER TO %I', p.proname, pg_get_function_identity_arguments(p.oid), :'owner')
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public' AND p.proowner <> (SELECT oid FROM pg_roles WHERE rolname = :'owner') \gexec

-- Tables and sequences the owner creates from now on are usable by the application. Migration V10
-- then narrows audit_events to INSERT/SELECT and hides Flyway's history table.
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO :"app";

-- Existing tables get the same privileges, except the audit log and Flyway's history.
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO %I', tablename, :'app')
FROM pg_tables WHERE schemaname = 'public' AND tablename NOT IN ('audit_events', 'flyway_schema_history') \gexec
SELECT format('GRANT SELECT, INSERT ON public.audit_events TO %I', :'app')
WHERE to_regclass('public.audit_events') IS NOT NULL \gexec
SELECT format('REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_events FROM %I', :'app')
WHERE to_regclass('public.audit_events') IS NOT NULL \gexec
SELECT format('REVOKE ALL ON public.flyway_schema_history FROM %I', :'app')
WHERE to_regclass('public.flyway_schema_history') IS NOT NULL \gexec
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app";
SQL

echo "ResolveX database roles '$DB_MIGRATION_USER' (migrations) and '$DB_APP_USER' (application) are ready."
