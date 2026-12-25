#!/bin/sh
# RC3: create the restricted runtime role. The bootstrap user (POSTGRES_USER) is the
# owner/admin role used only by the one-shot migrate service; the API connects as
# contextodian_app, which cannot bypass row-level security.
set -e

if [ -z "$POSTGRES_APP_PASSWORD" ]; then
  echo "POSTGRES_APP_PASSWORD is required" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
  CREATE ROLE contextodian_app LOGIN PASSWORD '${POSTGRES_APP_PASSWORD}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
EOSQL
