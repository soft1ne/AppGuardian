#!/bin/sh
# Crée les rôles guardian_migrator et guardian_app (moindre privilège). Idempotent.
# Les mots de passe viennent de fichiers et ne sont ni affichés ni placés en argument :
# psql les lit par \set depuis le fichier monté.
set -eu
: "${MIGRATOR_PASSWORD_FILE:=/run/secrets/db_migrator_password}" "${APP_PASSWORD_FILE:=/run/secrets/db_app_password}"
export MIGRATOR_PASSWORD_FILE APP_PASSWORD_FILE
[ -s "$MIGRATOR_PASSWORD_FILE" ] && [ -s "$APP_PASSWORD_FILE" ] || { echo "secrets de base de données absents ou vides" >&2; exit 1; }
psql -v ON_ERROR_STOP=1 -q -X -U "${POSTGRES_USER:?}" -d "${POSTGRES_DB:?}" <<'SQL'
\set migrator_password `cat "$MIGRATOR_PASSWORD_FILE"`
\set app_password `cat "$APP_PASSWORD_FILE"`
SET log_statement = 'none';
SELECT 'CREATE ROLE guardian_migrator' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'guardian_migrator') \gexec
SELECT 'CREATE ROLE guardian_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'guardian_app') \gexec
ALTER ROLE guardian_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD :'migrator_password';
ALTER ROLE guardian_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD :'app_password';
ALTER ROLE guardian_app SET statement_timeout = '30s';
ALTER ROLE guardian_app SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE guardian_app SET lock_timeout = '10s';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO guardian_migrator;
GRANT USAGE ON SCHEMA public TO guardian_app;
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO guardian_app, guardian_migrator', current_database()) \gexec
SQL
echo "rôles guardian_migrator et guardian_app prêts"
