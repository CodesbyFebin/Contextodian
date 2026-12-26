#!/usr/bin/env node
// Backup: node scripts/pg-backup.mjs --database-url <owner url> --out backup.json
// Restore: node scripts/pg-restore.mjs --database-url <owner url> --in backup.json
//
// Use an owner/admin connection string: the backup reads every tenant table, and the
// restore replaces them. Both scripts exit non-zero on failure.
import { readFileSync, writeFileSync } from 'node:fs';
import { createBackup, restoreBackup, verifyBackup } from '../src/storage/pg-backup.js';

const args = process.argv.slice(2);
const option = name => { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : undefined; };
const databaseUrl = option('database-url') || process.env.CONTEXTODIAN_MIGRATION_DATABASE_URL;
const mode = args.includes('--in') ? 'restore' : 'backup';
const file = mode === 'restore' ? option('in') : option('out');

if (!databaseUrl || !file) {
  console.error('Usage: node scripts/pg-backup.mjs --database-url <url> --out backup.json');
  console.error('       node scripts/pg-restore.mjs --database-url <url> --in backup.json');
  process.exit(2);
}

try {
  if (mode === 'backup') {
    const backup = await createBackup({ adminUrl: databaseUrl });
    writeFileSync(file, JSON.stringify(backup), { mode: 0o600 });
    console.log(JSON.stringify({ backup: file, counts: backup.counts, sha256: backup.sha256 }));
  } else {
    const backup = JSON.parse(readFileSync(file, 'utf8'));
    if (!verifyBackup(backup)) throw Error('Backup checksum does not match its contents');
    const result = await restoreBackup({ adminUrl: databaseUrl, backup });
    console.log(JSON.stringify({ restored_from: file, ...result }));
  }
} catch (error) {
  console.error('Backup/restore failed:', error.message);
  process.exit(1);
}
