import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { httpError } from '../http-error.js';
import { AUDIT_GENESIS } from '../audit.js';

// Single-process JSON state store with serialized transactions.
// A transaction snapshots state, applies its work and only publishes it after the
// atomic file write succeeds. Multi-process deployments must use the PostgreSQL store.
const COLLECTIONS = ['sources', 'agents', 'marketplace', 'runs', 'trust_agents', 'api_keys', 'audit_events', 'audit_checkpoints'];
const emptyState = () => ({ version: 3, sources: [], agents: [], marketplace: [], runs: [],
  trust_agents: [], api_keys: [], intents: [], audit_events: [], audit_checkpoints: [] });
const clone = value => value === undefined ? undefined : structuredClone(value);

export function createJsonStore({ dataDir, defaultTenant = 'default' }) {
  mkdirSync(dataDir, { recursive: true });
  const statePath = join(dataDir, 'state.json');
  let state = load();
  let queue = Promise.resolve();

  function load() {
    let raw = null;
    try { raw = JSON.parse(readFileSync(statePath, 'utf8')); }
    catch (err) { if (err.code !== 'ENOENT') throw err; }
    const loaded = { ...emptyState(), ...(raw || {}) };
    // Records written before RC1 carry no tenant; they belong to the default tenant.
    for (const collection of COLLECTIONS)
      loaded[collection] = (loaded[collection] || []).map(x => x.tenant_id ? x : { ...x, tenant_id: defaultTenant });
    loaded.intents = (loaded.intents || []).map(x => x.tenant_id ? x : { ...x, tenant_id: defaultTenant });
    loaded.version = 3;
    return loaded;
  }

  function persist() {
    writeFileSync(statePath + '.tmp', JSON.stringify(state), { mode: 0o600 });
    renameSync(statePath + '.tmp', statePath);
  }

  const scoped = (tenant, collection) => state[collection].filter(x => x.tenant_id === tenant);
  const findScoped = (tenant, collection, id) =>
    state[collection].find(x => x.tenant_id === tenant && x.id === id);

  function makeTx(markDirty) {
    return {
      list: async (tenant, collection) => scoped(tenant, collection).map(clone),
      get: async (tenant, collection, id) => clone(findScoped(tenant, collection, id) ?? null),
      insert: async (tenant, collection, doc) => {
        if (findScoped(tenant, collection, doc.id)) throw httpError(409, 'Record already exists');
        const stored = { ...clone(doc), tenant_id: tenant };
        state[collection].push(stored);
        markDirty();
        return clone(stored);
      },
      remove: async (tenant, collection, id) => {
        const index = state[collection].findIndex(x => x.tenant_id === tenant && x.id === id);
        if (index < 0) return false;
        state[collection].splice(index, 1);
        markDirty();
        return true;
      },
      getSourcesByIds: async (tenant, ids) => {
        const wanted = new Set(ids);
        return scoped(tenant, 'sources').filter(x => wanted.has(x.id)).map(clone);
      },
      listAgents: async tenant => scoped(tenant, 'trust_agents').map(clone),
      insertAgent: async (tenant, agent) => {
        if (findScoped(tenant, 'trust_agents', agent.id)) throw httpError(409, 'Agent already exists');
        state.trust_agents.push({ ...clone(agent), tenant_id: tenant });
        markDirty();
        return clone(state.trust_agents.at(-1));
      },
      // The nonce claim and the intent row land in the same transaction; the in-memory
      // uniqueness check is the JSON-store equivalent of the PostgreSQL unique index.
      insertIntent: async (tenant, record) => {
        if (state.intents.some(x => x.tenant_id === tenant && x.id === record.id))
          throw httpError(409, 'Intent already exists');
        if (state.intents.some(x => x.tenant_id === tenant && x.intent.agent_id === record.intent.agent_id &&
            x.intent.nonce === record.intent.nonce))
          throw httpError(409, 'Replay detected');
        state.intents.push({ ...clone(record), tenant_id: tenant });
        markDirty();
        return clone(state.intents.at(-1));
      },
      getIntent: async (tenant, id) => clone(state.intents.find(x => x.tenant_id === tenant && x.id === id) ?? null),
      saveIntent: async (tenant, record) => {
        const index = state.intents.findIndex(x => x.tenant_id === tenant && x.id === record.id);
        if (index < 0) throw httpError(404, 'Unknown intent');
        state.intents[index] = { ...clone(record), tenant_id: tenant };
        markDirty();
      },
      listIntents: async tenant => state.intents.filter(x => x.tenant_id === tenant).map(clone),
      insertApiKey: async (tenant, key) => {
        if (state.api_keys.some(x => x.key_hash === key.key_hash)) throw httpError(409, 'API key already exists');
        state.api_keys.push({ ...clone(key), tenant_id: tenant });
        markDirty();
        return clone(state.api_keys.at(-1));
      },
      listApiKeys: async tenant => scoped(tenant, 'api_keys').map(clone),
      // RC5 AuditVault: one serialized transaction per store call, and the sequence check
      // below rejects a duplicate seq exactly as the PostgreSQL primary key does.
      auditLockHead: async tenant => {
        const events = state.audit_events.filter(x => x.tenant_id === tenant);
        const last = events.reduce((a, b) => (Number(b.seq) > Number(a.seq) ? b : a), { seq: 0, hash: AUDIT_GENESIS });
        return { seq: Number(last.seq), hash: last.hash };
      },
      auditHead: async tenant => {
        const events = state.audit_events.filter(x => x.tenant_id === tenant);
        const last = events.reduce((a, b) => (Number(b.seq) > Number(a.seq) ? b : a), { seq: 0, hash: AUDIT_GENESIS });
        return { seq: Number(last.seq), hash: last.hash };
      },
      auditInsert: async (tenant, event) => {
        if (state.audit_events.some(x => x.tenant_id === tenant && Number(x.seq) === Number(event.seq)))
          throw httpError(409, 'Audit sequence conflict');
        state.audit_events.push({ ...clone(event), tenant_id: tenant });
        markDirty();
        return clone(event);
      },
      auditList: async (tenant, { after = 0, limit = 100 } = {}) => state.audit_events
        .filter(x => x.tenant_id === tenant && Number(x.seq) > after)
        .sort((a, b) => a.seq - b.seq).slice(0, limit).map(clone),
      auditInsertCheckpoint: async (tenant, checkpoint) => {
        const doc = { id: checkpoint.id, ...clone(checkpoint) };
        state.audit_checkpoints.push({ ...doc, tenant_id: tenant });
        markDirty();
        return doc;
      },
      auditListCheckpoints: async tenant => state.audit_checkpoints
        .filter(x => x.tenant_id === tenant).sort((a, b) => a.seq - b.seq).map(clone),
      revokeApiKey: async (tenant, id) => {
        const key = state.api_keys.find(x => x.tenant_id === tenant && x.id === id);
        if (!key) return false;
        key.revoked_at = new Date().toISOString();
        markDirty();
        return true;
      }
    };
  }

  async function transaction(work) {
    const run = queue.then(async () => {
      const snapshot = structuredClone(state);
      let dirty = false;
      try {
        const result = await work(makeTx(() => { dirty = true; }));
        if (dirty) persist(); // read-only transactions never depend on a successful write
        return result;
      } catch (error) {
        state = snapshot;
        throw error;
      }
    });
    queue = run.then(() => {}, () => {});
    return run;
  }

  return {
    kind: 'json',
    transaction,
    findApiKeyByHash: async hash => {
      const key = state.api_keys.find(x => x.key_hash === hash && !x.revoked_at);
      return key ? clone(key) : null;
    },
    close: async () => {}
  };
}
