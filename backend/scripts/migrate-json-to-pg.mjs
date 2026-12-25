#!/usr/bin/env node
// Copies a Contextodian JSON state file into PostgreSQL.
//
//   node scripts/migrate-json-to-pg.mjs --state ../data/state.json \
//        --database-url postgres://user:pass@host/db [--dry-run] [--default-tenant default]
//
// The source file is read only and never modified. Everything is written in one
// transaction; on any error nothing is written and the command exits non-zero.
import { readFileSync } from 'node:fs';
import { createPgStore } from '../src/storage/pg-store.js';
import { runMigrations } from '../src/storage/pg-roles.js';
import { migrateJsonState, validateJsonState } from '../src/storage/migrate-json.js';

const args = process.argv.slice(2);
const option = name => { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : undefined; };
const statePath = option('state');
const databaseUrl = option('database-url') || process.env.DATABASE_URL;
const dryRun = args.includes('--dry-run');
const defaultTenant = option('default-tenant') || 'default';

if (!statePath || !databaseUrl || args.includes('--help')) {
  console.error('Usage: node scripts/migrate-json-to-pg.mjs --state <state.json> --database-url <postgres url> [--dry-run] [--default-tenant <tenant>]');
  process.exit(2);
}

try {
  const state = validateJsonState(JSON.parse(readFileSync(statePath, 'utf8')));
  // The connection string given here is an owner/admin URL: it applies migrations first.
  await runMigrations({ adminUrl: databaseUrl });
  const store = await createPgStore({ connectionString: databaseUrl });
  try {
    const result = await migrateJsonState({ state, store, dryRun, defaultTenant });
    console.log(JSON.stringify({ source: statePath, source_modified: false, ...result }, null, 2));
  } finally { await store.close(); }
} catch (error) {
  console.error('Migration failed, nothing was written:', error.message);
  process.exit(1);
}
