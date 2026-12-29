#!/usr/bin/env bash
# Creates the two least-privilege database roles used by the platform:
#   sac_owner    - owns schema objects, runs Alembic DDL migrations (NOSUPERUSER, NOBYPASSRLS)
#   sac_app_user - runtime role used by FastAPI (NOSUPERUSER, NOBYPASSRLS -> RLS always applies)
set -euo pipefail

: "${SAC_DB_OWNER_PASSWORD:?SAC_DB_OWNER_PASSWORD is required}"
: "${SAC_DB_APP_PASSWORD:?SAC_DB_APP_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v owner_pwd="$SAC_DB_OWNER_PASSWORD" -v app_pwd="$SAC_DB_APP_PASSWORD" <<'EOSQL'
SELECT format('CREATE ROLE sac_owner LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', :'owner_pwd')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sac_owner') \gexec
SELECT format('ALTER ROLE sac_owner WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', :'owner_pwd') \gexec
SELECT format('CREATE ROLE sac_app_user LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', :'app_pwd')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sac_app_user') \gexec
SELECT format('ALTER ROLE sac_app_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', :'app_pwd') \gexec
ALTER SCHEMA public OWNER TO sac_owner;
GRANT USAGE ON SCHEMA public TO sac_app_user;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
EOSQL
