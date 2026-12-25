#!/usr/bin/env node
// Restore: node scripts/pg-restore.mjs --database-url <owner url> --in backup.json
//
// Use an owner/admin connection string. The restore verifies the backup checksum,
// replaces every tenant table in one transaction and exits non-zero on failure.
import { readFileSync } from 'node:fs';
import { restoreBackup, verifyBackup } from '../src/storage/pg-backup.js';

const args = process.argv.slice(2);
const option = name => { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : undefined; };
const databaseUrl = option('database-url') || process.env.CONTEXTODIAN_MIGRATION_DATABASE_URL;
const file = option('in');

if (!databaseUrl || !file) {
  console.error('Usage: node scripts/pg-restore.mjs --database-url <url> --in backup.json');
  process.exit(2);
}

try {
  const backup = JSON.parse(readFileSync(file, 'utf8'));
  if (!verifyBackup(backup)) throw Error('Backup checksum does not match its contents');
  const result = await restoreBackup({ adminUrl: databaseUrl, backup });
  console.log(JSON.stringify({ restored_from: file, ...result }));
} catch (error) {
  console.error('Restore failed:', error.message);
  process.exit(1);
}
