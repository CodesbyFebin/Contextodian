import { randomUUID, sign } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createJsonStore } from '../../src/storage/json-store.js';
import { createAuth } from '../../src/auth.js';
import { createKeyring } from '../../src/trust/keyring.js';
import { createContextodianApp } from '../../src/app.js';
import { canonical } from '../../src/trust/protocol.js';

// Starts the real Express app in-process on an ephemeral port, backed by a JSON store
// in a temp directory. Tests drive it over HTTP exactly as a client would.
export async function startApp({ dataDir, workspaceKey, rateLimitPerMinute = 1000, store, config: overrides = {} } = {}) {
  dataDir ??= mkdtempSync(join(tmpdir(), 'contextodian-app-'));
  workspaceKey ??= 'test-workspace-key-' + randomUUID();
  const ownsStore = !store;
  store ??= createJsonStore({ dataDir, defaultTenant: 'default' });
  const keyring = createKeyring({ dataDir });
  const auth = createAuth({ workspaceKey, workspaceTenant: 'default', store, rateLimitPerMinute });
  const config = { maxTokens: 4000, allowProofExport: false, enableOllama: false,
    ollamaUrl: 'http://127.0.0.1:11434', executionLeaseMs: 30000, executionTimeoutMs: 60000,
    version: '3.0.0-rc3-test', ...overrides };
  const app = createContextodianApp({ store, auth, keyring, config });
  const server = await new Promise(resolve => {
    const listener = app.listen(0, '127.0.0.1', () => resolve(listener));
  });
  const base = 'http://127.0.0.1:' + server.address().port;
  async function request(path, { body, key = workspaceKey, method } = {}) {
    const response = await fetch(base + path, {
      method: method || (body ? 'POST' : 'GET'),
      headers: { 'content-type': 'application/json', ...(key ? { Authorization: 'Bearer ' + key } : {}) },
      body: body ? JSON.stringify(body) : undefined
    });
    return { status: response.status, data: await response.json() };
  }
  return {
    base, request, store, dataDir, workspaceKey, keyring, app,
    close: async () => { await new Promise(resolve => server.close(resolve)); if (ownsStore) await store.close(); }
  };
}

export function signedIntent({ agentId, sourceIds, task = 'Retry with backoff', maxTokens = 250,
  nonce = randomUUID(), expiresIn = 60000, privateKey, execution }) {
  const intent = { agent_id: agentId, task, source_ids: sourceIds, max_tokens: maxTokens, nonce,
    expires_at: new Date(Date.now() + expiresIn).toISOString(), ...(execution ? { execution } : {}) };
  const signature = sign(null, Buffer.from('contextodian/intent/v1\n' + canonical(intent)), privateKey)
    .toString('base64url');
  return { intent, signature };
}
