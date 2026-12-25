import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MIGRATIONS_DIR = fileURLToPath(new URL('./migrations', import.meta.url));

// Applies every *.sql file in migrations/ once, in name order, each inside its own
// transaction, recording it in contextodian_migrations. Re-running is a no-op.
export async function applyMigrations(client) {
  await client.query(`CREATE TABLE IF NOT EXISTS contextodian_migrations (
    id text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
  const applied = new Set((await client.query('SELECT id FROM contextodian_migrations')).rows.map(r => r.id));
  const files = readdirSync(MIGRATIONS_DIR).filter(name => name.endsWith('.sql')).sort();
  const ran = [];
  for (const file of files) {
    if (applied.has(file)) continue;
    await client.query('BEGIN');
    try {
      await client.query(readFileSync(join(MIGRATIONS_DIR, file), 'utf8'));
      await client.query('INSERT INTO contextodian_migrations (id) VALUES ($1)', [file]);
      await client.query('COMMIT');
      ran.push(file);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
  }
  return ran;
}
