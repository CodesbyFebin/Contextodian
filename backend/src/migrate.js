#!/usr/bin/env node
// Applies Contextodian database migrations with the owner/admin role, then grants the
// runtime role its privileges.
//
//   CONTEXTODIAN_MIGRATION_DATABASE_URL=postgres://owner:...@host/db \
//   CONTEXTODIAN_APP_ROLE=contextodian_app \
//   node src/migrate.js
//
// The runtime role (DATABASE_URL) is never used here. Exits non-zero on failure.
import dotenv from 'dotenv';
import { fileURLToPath } from 'node:url';
import { runMigrations } from './storage/pg-roles.js';

dotenv.config({ path: process.env.CONTEXTODIAN_ENV_PATH || fileURLToPath(new URL('../../.env', import.meta.url)) });

try {
  const result = await runMigrations({
    adminUrl: process.env.CONTEXTODIAN_MIGRATION_DATABASE_URL,
    appRole: process.env.CONTEXTODIAN_APP_ROLE || null
  });
  console.log(JSON.stringify({ migrations_applied: result.applied, granted_role: result.granted_role }));
} catch (error) {
  console.error('Migration failed:', error.message);
  process.exit(1);
}
