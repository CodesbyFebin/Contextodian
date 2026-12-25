import dotenv from 'dotenv';
import { startTelemetry } from './telemetry.js';
import { fileURLToPath } from 'node:url';
import { createJsonStore } from './storage/json-store.js';
import { createPgStore } from './storage/pg-store.js';
import { runMigrations } from './storage/pg-roles.js';
import { createAuth } from './auth.js';
import { createKeyring } from './trust/keyring.js';
import { createContextodianApp } from './app.js';

dotenv.config({ path: process.env.CONTEXTODIAN_ENV_PATH || fileURLToPath(new URL('../../.env', import.meta.url)) });

const key = process.env.CONTEXTODIAN_API_KEY;
if (!key || key.length < 24 || key.startsWith('replace-'))
  throw Error('Set a strong CONTEXTODIAN_API_KEY (24+ characters)');

const dataDir = process.env.DATA_DIR || './data';
const workspaceTenant = process.env.CONTEXTODIAN_TENANT || 'default';

// PostgreSQL when DATABASE_URL is set (multi-process, transactional), JSON file otherwise (single process).
//
// RC3 roles: DATABASE_URL is the restricted runtime role (NOSUPERUSER NOBYPASSRLS).
// CONTEXTODIAN_MIGRATION_DATABASE_URL, if given, is the owner role used only for
// migrations and grants before the store opens. The runtime role must not be able to
// bypass row-level security; CONTEXTODIAN_ALLOW_PRIVILEGED_DB=1 is an explicit local-dev
// opt-out and prints a warning.
let store;
if (process.env.DATABASE_URL) {
  if (process.env.CONTEXTODIAN_MIGRATION_DATABASE_URL) {
    const migration = await runMigrations({ adminUrl: process.env.CONTEXTODIAN_MIGRATION_DATABASE_URL,
      appRole: process.env.CONTEXTODIAN_APP_ROLE || null });
    console.log('Contextodian migrations applied:', JSON.stringify(migration));
  }
  const allowPrivileged = process.env.CONTEXTODIAN_ALLOW_PRIVILEGED_DB === '1';
  if (allowPrivileged) console.warn('CONTEXTODIAN_ALLOW_PRIVILEGED_DB=1: database privilege validation is disabled');
  store = await createPgStore({ connectionString: process.env.DATABASE_URL,
    poolMax: Number(process.env.CONTEXTODIAN_PG_POOL_MAX || 10), validatePrivileges: !allowPrivileged });
} else {
  store = createJsonStore({ dataDir, defaultTenant: workspaceTenant });
}

const keyring = createKeyring({ dataDir });
const config = {
  frontendUrl: process.env.FRONTEND_URL || 'http://localhost:5173',
  maxTokens: Number(process.env.CONTEXTODIAN_MAX_TOKENS || 4000),
  allowProofExport: process.env.CONTEXTODIAN_ALLOW_PROOF_EXPORT === '1',
  enableOllama: process.env.ENABLE_OLLAMA === '1',
  ollamaUrl: process.env.OLLAMA_URL || 'http://localhost:11434',
  executionLeaseMs: Number(process.env.CONTEXTODIAN_EXECUTION_LEASE_MS || 30000),
  executionTimeoutMs: Number(process.env.CONTEXTODIAN_EXECUTION_TIMEOUT_MS || 60000),
  // Only for a provider documented to reject a request before running it (4xx = not executed).
  providerRejectsBeforeExecution: process.env.CONTEXTODIAN_PROVIDER_REJECTS_BEFORE_EXECUTION === '1',
  version: '3.0.0-rc6'
};
const auth = createAuth({ workspaceKey: key, workspaceTenant, store,
  rateLimitPerMinute: Number(process.env.CONTEXTODIAN_RATE_LIMIT_PER_MIN || 120) });

const telemetry = startTelemetry();
const app = createContextodianApp({ store, auth, keyring, config });
const server = app.listen(Number(process.env.PORT || 4000), '0.0.0.0');
for (const signal of ['SIGTERM', 'SIGINT'])
  process.on(signal, () => { server.close(); Promise.allSettled([store.close(), telemetry?.shutdown()]).finally(() => process.exit(0)); });
