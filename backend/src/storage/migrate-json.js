// RC2: lossless JSON -> PostgreSQL migration.
//
// The source state.json is never modified, so rollback is simply "keep running the JSON
// store". The destination writes happen in one transaction: any failure leaves the
// database exactly as it was. Re-running skips records that already exist.
const RECORD_COLLECTIONS = ['sources', 'agents', 'marketplace', 'runs', 'trust_agents'];
const ALL_COLLECTIONS = [...RECORD_COLLECTIONS, 'intents', 'api_keys'];

export function validateJsonState(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('State must be a JSON object');
  const state = {};
  for (const name of ALL_COLLECTIONS) {
    const list = raw[name] ?? [];
    if (!Array.isArray(list)) throw Error(`Collection ${name} must be an array`);
    const seen = new Set();
    for (const item of list) {
      if (!item || typeof item !== 'object' || typeof item.id !== 'string' || !item.id)
        throw Error(`${name} record requires a string id`);
      if (seen.has(item.id)) throw Error(`Duplicate id ${item.id} in ${name}`);
      seen.add(item.id);
      if (name === 'sources' && typeof item.text !== 'string') throw Error(`Source ${item.id} has no text`);
      if (name === 'api_keys' && typeof item.key_hash !== 'string')
        throw Error(`API key ${item.id} has no key_hash`);
      if (name === 'intents') {
        if (!item.intent || typeof item.intent !== 'object' || typeof item.intent.agent_id !== 'string' ||
            typeof item.intent.nonce !== 'string' || typeof item.state !== 'string' ||
            typeof item.admitted_at !== 'string')
          throw Error(`Intent ${item.id} is missing intent, state, nonce or admitted_at`);
      }
    }
    state[name] = list;
  }
  return state;
}

export async function migrateJsonState({ state, store, dryRun = false, defaultTenant = 'default' }) {
  const tenantOf = record => (typeof record.tenant_id === 'string' && record.tenant_id)
    ? record.tenant_id : defaultTenant;
  const counts = Object.fromEntries(ALL_COLLECTIONS.map(name => [name, { inserted: 0, skipped: 0 }]));
  if (dryRun) {
    for (const name of ALL_COLLECTIONS) counts[name].inserted = state[name].length;
    return { dryRun: true, counts };
  }
  const attempt = async (work, name) => {
    try { await work(); counts[name].inserted += 1; }
    catch (error) { if (error.status === 409) counts[name].skipped += 1; else throw error; }
  };
  await store.transaction(async tx => {
    for (const name of RECORD_COLLECTIONS)
      for (const record of state[name]) {
        const doc = { ...record, tenant_id: tenantOf(record) };
        await attempt(() => tx.insert(tenantOf(record), name, doc), name);
      }
    for (const record of state.intents) {
      const doc = { ...record, tenant_id: tenantOf(record) };
      await attempt(() => tx.insertIntent(tenantOf(record), doc), 'intents');
    }
    for (const key of state.api_keys) {
      const doc = { ...key, tenant_id: tenantOf(key) };
      await attempt(() => tx.insertApiKey(tenantOf(key), doc), 'api_keys');
    }
  });
  return { dryRun: false, counts };
}
