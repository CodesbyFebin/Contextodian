-- RC2: database-enforced tenant isolation with row-level security.
--
-- Every policy compares tenant_id with the transaction-local setting
-- contextodian.tenant_id, which pg-store.js sets with set_config(..., true) before
-- each query. An unset or empty setting matches no row (fail closed).
--
-- RLS does not apply to superusers or roles with BYPASSRLS. The application must
-- connect as a role created with NOSUPERUSER NOBYPASSRLS, for example:
--
--   CREATE ROLE contextodian_app LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS;
--   GRANT USAGE ON SCHEMA public TO contextodian_app;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON
--     contextodian_records, contextodian_intents, contextodian_api_keys TO contextodian_app;
--
-- Migrations must be applied by an owner role before the application role starts.

ALTER TABLE contextodian_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE contextodian_records FORCE ROW LEVEL SECURITY;
CREATE POLICY contextodian_records_tenant ON contextodian_records
  USING (tenant_id = current_setting('contextodian.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('contextodian.tenant_id', true));

ALTER TABLE contextodian_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE contextodian_intents FORCE ROW LEVEL SECURITY;
CREATE POLICY contextodian_intents_tenant ON contextodian_intents
  USING (tenant_id = current_setting('contextodian.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('contextodian.tenant_id', true));

ALTER TABLE contextodian_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE contextodian_api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY contextodian_api_keys_tenant ON contextodian_api_keys
  USING (tenant_id = current_setting('contextodian.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('contextodian.tenant_id', true));
-- Key authentication happens before a tenant is known: a caller may select exactly
-- the row whose hash it already presents.
CREATE POLICY contextodian_api_keys_lookup ON contextodian_api_keys
  FOR SELECT USING (key_hash = current_setting('contextodian.api_key_hash', true));
