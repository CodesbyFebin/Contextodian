#!/usr/bin/env bash
# Integration test only, against the disposable compose CI stack.
set -euo pipefail
dump=$(mktemp)
trap 'rm -f "$dump"' EXIT
docker compose exec -T postgres pg_dump -U contextodian_admin -d contextodian -Fc > "$dump"
test -s "$dump"
docker compose exec -T postgres createdb -U contextodian_admin contextodian_restore
docker compose exec -T postgres pg_restore -U contextodian_admin --exit-on-error -d contextodian_restore < "$dump"
# Compare all tenant tables by canonical JSON row ordering, including permissions
# and durable nonce claims. Restoring in a separate DB never touches the original.
for table in contextodian_records contextodian_intents contextodian_api_keys contextodian_audit_events contextodian_audit_heads contextodian_audit_checkpoints; do
  for db in contextodian contextodian_restore; do
    docker compose exec -T postgres psql -XAt -v ON_ERROR_STOP=1 -U contextodian_admin -d "$db" \
      -c "SELECT md5(coalesce(string_agg(to_jsonb(t)::text, E'\\n' ORDER BY to_jsonb(t)::text),'')) FROM $table t" > "$dump.$db"
  done
  cmp "$dump.contextodian" "$dump.contextodian_restore"
done
rm -f "$dump.contextodian" "$dump.contextodian_restore"
# Restricted role cannot read another tenant's restored rows.
docker compose exec -T postgres psql -XAt -v ON_ERROR_STOP=1 -U contextodian_admin -d contextodian_restore \
  -c "SET ROLE contextodian_app; SET contextodian.tenant_id = 'unrelated-tenant'; SELECT count(*) FROM contextodian_intents" | grep -qx 0
echo 'Restore data equality and RLS check passed'
