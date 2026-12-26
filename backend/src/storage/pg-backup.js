import { createHash } from 'node:crypto';
import pg from 'pg';
import { canonical } from '../trust/protocol.js';

// RC6 DeployGuard: logical backup and restoration of a Contextodian PostgreSQL database.
// The backup is one JSON document with a SHA-256 over its canonical contents; restore
// refuses a backup whose checksum does not match. Restore runs in one transaction.
export const BACKUP_TABLES = ['contextodian_records', 'contextodian_intents', 'contextodian_api_keys',
  'contextodian_audit_events', 'contextodian_audit_heads', 'contextodian_audit_checkpoints'];

const digestOf = tables => createHash('sha256').update(canonical({ tables })).digest('hex');

export async function createBackup({ adminUrl }) {
  if (!adminUrl) throw Error('A database URL is required');
  const pool = new pg.Pool({ connectionString: adminUrl, max: 1 });
  try {
    const client = await pool.connect();
    try {
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      // Refuse a role whose RLS policy would silently omit other tenants.
      await client.query('SET LOCAL row_security = off');
      const tables = {};
      for (const table of BACKUP_TABLES) {
        const result = await client.query(`SELECT json_agg(row_to_json(t)) AS rows FROM ${table} t`);
        tables[table] = result.rows[0].rows ?? [];
      }
      await client.query('COMMIT');
      return { protocol: 'contextodian/pg-backup/v1', created_at: new Date().toISOString(),
        tables, counts: Object.fromEntries(BACKUP_TABLES.map(t => [t, tables[t].length])),
        sha256: digestOf(tables) };
    } catch (error) { await client.query('ROLLBACK').catch(()=>{}); throw error; } finally { client.release(); }
  } finally { await pool.end(); }
}

export function verifyBackup(backup) {
  if (!backup || backup.protocol !== 'contextodian/pg-backup/v1' || typeof backup.tables !== 'object') return false;
  if (!backup.tables || Object.keys(backup.tables).length !== BACKUP_TABLES.length ||
      BACKUP_TABLES.some(t => !Array.isArray(backup.tables[t]) || backup.counts?.[t] !== backup.tables[t].length)) return false;
  return digestOf(backup.tables) === backup.sha256;
}

export async function restoreBackup({ adminUrl, backup }) {
  if (!adminUrl) throw Error('A database URL is required');
  if (!verifyBackup(backup)) throw Error('Backup checksum does not match its contents');
  const pool = new pg.Pool({ connectionString: adminUrl, max: 1 });
  try {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SET LOCAL row_security = off');
      await client.query(`TRUNCATE ${BACKUP_TABLES.join(', ')}`);
      for (const table of BACKUP_TABLES) {
        const rows = backup.tables[table] ?? [];
        if (!rows.length) continue;
        await client.query(`INSERT INTO ${table} SELECT * FROM json_populate_recordset(NULL::${table}, $1::json)`,
          [JSON.stringify(rows)]);
      }
      await client.query('COMMIT');
      return { restored: backup.counts, sha256: backup.sha256 };
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch {}
      throw error;
    } finally { client.release(); }
  } finally { await pool.end(); }
}
