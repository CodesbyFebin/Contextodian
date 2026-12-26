import pg from 'pg';
import { applyMigrations } from './migrate.js';

const { Pool } = pg;
const ROLE_NAME = /^[a-z_][a-z0-9_]{0,62}$/;
const TENANT_TABLES = ['contextodian_records', 'contextodian_intents', 'contextodian_api_keys',
  'contextodian_audit_events', 'contextodian_audit_heads', 'contextodian_audit_checkpoints'];

// RC3: migrations run with an owner/admin connection string, never with the runtime role.
// After applying migrations this also grants the runtime role its table privileges.
export async function runMigrations({ adminUrl, appRole }) {
  if (!adminUrl) throw Error('CONTEXTODIAN_MIGRATION_DATABASE_URL is required to run migrations');
  if (appRole !== undefined && appRole !== null && !ROLE_NAME.test(appRole))
    throw Error('Invalid application role name');
  const pool = new Pool({ connectionString: adminUrl, max: 1 });
  try {
    const client = await pool.connect();
    try {
      const applied = await applyMigrations(client);
      if (appRole) {
        await client.query(`GRANT USAGE ON SCHEMA public TO "${appRole}"`);
        await client.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${TENANT_TABLES.join(', ')} TO "${appRole}"`);
      }
      return { applied, granted_role: appRole ?? null };
    } finally { client.release(); }
  } finally { await pool.end(); }
}

// RC3 + RC4: the runtime role must not be able to bypass row-level security.
//
// Checked at startup; any failure stops the server:
//  - the role itself must not be SUPERUSER or BYPASSRLS, and must not hold CREATEROLE
//    (a role manager could grant itself a bypassing role);
//  - it must not be a member of any role that is SUPERUSER or BYPASSRLS (inherited bypass);
//  - it must not own the tenant tables or the schema (an owner can ALTER TABLE ... DISABLE
//    ROW LEVEL SECURITY, or replace objects);
//  - the three tenant tables must resolve, schema-qualified, in the expected schema;
//  - row-level security must be enabled and forced on all three.
export async function checkRuntimePrivileges(pool, { schema = 'public' } = {}) {
  const me = (await pool.query(
    `SELECT current_user AS role, rolsuper AS superuser, rolbypassrls AS bypass_rls,
            rolcreaterole AS create_role
       FROM pg_roles WHERE rolname = current_user`)).rows[0];
  if (!me) return { ok: false, reason: 'cannot read pg_roles for the current database user' };
  if (me.superuser || me.bypass_rls)
    return { ok: false, role: me.role,
      reason: `database role "${me.role}" is a superuser or has BYPASSRLS, so row-level security would not apply` };
  if (me.create_role)
    return { ok: false, role: me.role,
      reason: `database role "${me.role}" has CREATEROLE and could grant itself a role that bypasses row-level security` };

  const inherited = (await pool.query(
    `SELECT rolname FROM pg_roles
      WHERE (rolsuper OR rolbypassrls) AND rolname <> current_user
        AND pg_has_role(current_user, oid, 'MEMBER')`)).rows.map(r => r.rolname);
  if (inherited.length)
    return { ok: false, role: me.role,
      reason: `database role "${me.role}" inherits privileges from: ${inherited.join(', ')}` };

  // Schema-qualified resolution: the tables must exist in the expected schema, whatever
  // the connection's search_path is.
  const resolved = (await pool.query(
    `SELECT t AS name, to_regclass($2 || '.' || t) AS reg FROM unnest($1::text[]) AS t`,
    [TENANT_TABLES, schema])).rows;
  const missing = resolved.filter(r => r.reg === null).map(r => r.name);
  if (missing.length)
    return { ok: false, role: me.role,
      reason: `tenant tables are missing from schema "${schema}": ${missing.join(', ')}` };

  const tables = (await pool.query(
    `SELECT c.relname, pg_get_userbyid(c.relowner) AS owner,
            c.relrowsecurity, c.relforcerowsecurity
       FROM pg_class c WHERE c.oid = ANY($1::regclass[])`,
    [resolved.map(r => r.reg)])).rows;
  const owned = tables.filter(t => t.owner === me.role).map(t => t.relname);
  if (owned.length)
    return { ok: false, role: me.role,
      reason: `database role "${me.role}" owns tenant tables (${owned.join(', ')}) and could disable row-level security` };
  const schemaOwner = (await pool.query(
    `SELECT pg_get_userbyid(nspowner) AS owner FROM pg_namespace WHERE nspname = $1`, [schema])).rows[0];
  if (schemaOwner?.owner === me.role)
    return { ok: false, role: me.role,
      reason: `database role "${me.role}" owns schema "${schema}" and could replace its objects` };
  const insecure = tables.filter(t => !(t.relrowsecurity && t.relforcerowsecurity)).map(t => t.relname);
  if (insecure.length)
    return { ok: false, role: me.role,
      reason: 'row-level security is not enabled and forced on: ' + insecure.join(', ') };
  return { ok: true, role: me.role, schema };
}
