import pg from 'pg';
import { applyMigrations } from './migrate.js';

const { Pool } = pg;
const ROLE_NAME = /^[a-z_][a-z0-9_]{0,62}$/;
const TENANT_TABLES = ['contextodian_records', 'contextodian_intents', 'contextodian_api_keys'];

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

// RC3: the runtime role must not be able to bypass row-level security, and RLS must be
// enabled and forced on every tenant table. Called at startup; a failure stops the server.
export async function checkRuntimePrivileges(pool) {
  const me = (await pool.query(
    `SELECT current_user AS role, rolsuper AS superuser, rolbypassrls AS bypass_rls
       FROM pg_roles WHERE rolname = current_user`)).rows[0];
  if (!me) return { ok: false, reason: 'cannot read pg_roles for the current database user' };
  if (me.superuser || me.bypass_rls)
    return { ok: false, role: me.role,
      reason: `database role "${me.role}" is a superuser or has BYPASSRLS, so row-level security would not apply` };
  const rows = (await pool.query(
    `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY($1::text[])`,
    [TENANT_TABLES])).rows;
  const state = new Map(rows.map(r => [r.relname, r.relrowsecurity && r.relforcerowsecurity]));
  const missing = TENANT_TABLES.filter(name => state.get(name) !== true);
  if (missing.length)
    return { ok: false, role: me.role,
      reason: 'row-level security is not enabled and forced on: ' + missing.join(', ') };
  return { ok: true, role: me.role };
}
