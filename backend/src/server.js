import dotenv from 'dotenv';
import { fileURLToPath } from 'node:url';
import { createJsonStore } from './storage/json-store.js';
import { createPgStore } from './storage/pg-store.js';
import { createAuth } from './auth.js';
import { loadOrCreateServerSigner } from './trust/signing.js';
import { createContextodianApp } from './app.js';

dotenv.config({ path: process.env.CONTEXTODIAN_ENV_PATH || fileURLToPath(new URL('../../.env', import.meta.url)) });

const key = process.env.CONTEXTODIAN_API_KEY;
if (!key || key.length < 24 || key.startsWith('replace-'))
  throw Error('Set a strong CONTEXTODIAN_API_KEY (24+ characters)');

const dataDir = process.env.DATA_DIR || './data';
const workspaceTenant = process.env.CONTEXTODIAN_TENANT || 'default';

// PostgreSQL when DATABASE_URL is set (multi-process, transactional), JSON file otherwise (single process).
const store = process.env.DATABASE_URL
  ? await createPgStore({ connectionString: process.env.DATABASE_URL,
    poolMax: Number(process.env.CONTEXTODIAN_PG_POOL_MAX || 10) })
  : createJsonStore({ dataDir, defaultTenant: workspaceTenant });

const serverSigner = loadOrCreateServerSigner({ dataDir });
const config = {
  frontendUrl: process.env.FRONTEND_URL || 'http://localhost:5173',
  maxTokens: Number(process.env.CONTEXTODIAN_MAX_TOKENS || 4000),
  allowProofExport: process.env.CONTEXTODIAN_ALLOW_PROOF_EXPORT === '1',
  enableOllama: process.env.ENABLE_OLLAMA === '1',
  ollamaUrl: process.env.OLLAMA_URL || 'http://localhost:11434',
  version: '3.0.0-rc1'
};
const auth = createAuth({ workspaceKey: key, workspaceTenant, store,
  rateLimitPerMinute: Number(process.env.CONTEXTODIAN_RATE_LIMIT_PER_MIN || 120) });

const app = createContextodianApp({ store, auth, serverSigner, config });
const server = app.listen(Number(process.env.PORT || 4000), '0.0.0.0');
for (const signal of ['SIGTERM', 'SIGINT'])
  process.on(signal, () => { server.close(); store.close().finally(() => process.exit(0)); });
