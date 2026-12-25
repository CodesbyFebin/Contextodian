import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFile } from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { createPgStore } from '../src/storage/pg-store.js';
import { checkRuntimePrivileges, runMigrations } from '../src/storage/pg-roles.js';
import { createJsonStore } from '../src/storage/json-store.js';
import { migrateJsonState, validateJsonState } from '../src/storage/migrate-json.js';
import { startApp, signedIntent } from './support/fixture.mjs';
import { appendAudit, verifyAuditChain } from '../src/audit.js';
import { createBackup, restoreBackup, verifyBackup } from '../src/storage/pg-backup.js';

// Real PostgreSQL tests. They run when DATABASE_URL (or CONTEXTODIAN_TEST_DATABASE_URL)
// points at a disposable database; otherwise the suite reports them as skipped.
const connectionString = process.env.CONTEXTODIAN_TEST_DATABASE_URL || process.env.DATABASE_URL;
const skip = connectionString ? false : 'DATABASE_URL not set; PostgreSQL tests skipped';
const backendRoot = fileURLToPath(new URL('..', import.meta.url));

const freePort = () => new Promise((resolve, reject) => {
  const socket = createServer();
  socket.on('error', reject);
  socket.listen(0, '127.0.0.1', () => { const p = socket.address().port; socket.close(() => resolve(p)); });
});

async function waitForHealth(host, ms = 15000) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    try { if ((await fetch(host + '/health')).ok) return true; } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  return false;
}

async function reset() {
  await runMigrations({ adminUrl: connectionString }); // owner role applies migrations
  const pool = new pg.Pool({ connectionString });
  try {
    await pool.query('TRUNCATE contextodian_records, contextodian_intents, contextodian_api_keys,\n      contextodian_audit_events, contextodian_audit_heads, contextodian_audit_checkpoints');
  } finally { await pool.end(); }
}

test('postgres: tenant-scoped records, unique keys and transactional rollback', { skip }, async () => {
  await reset();
  const store = await createPgStore({ connectionString });
  try {
    await store.transaction(async tx => {
      await tx.insert('acme', 'sources', { id: 's1', name: 'acme doc', text: 'Retry with backoff.' });
      await tx.insert('globex', 'sources', { id: 's2', name: 'globex doc', text: 'Other.' });
    });
    assert.deepEqual((await store.transaction(tx => tx.list('acme', 'sources'))).map(x => x.id), ['s1']);
    assert.deepEqual((await store.transaction(tx => tx.list('globex', 'sources'))).map(x => x.id), ['s2']);
    assert.equal(await store.transaction(tx => tx.get('globex', 'sources', 's1')), null);
    assert.equal(await store.transaction(tx => tx.remove('globex', 'sources', 's1')), false);
    await assert.rejects(store.transaction(tx => tx.insert('acme', 'sources',
      { id: 's1', name: 'duplicate', text: 'x' })), /already exists/);

    await assert.rejects(store.transaction(async tx => {
      await tx.insert('acme', 'sources', { id: 'rolled-back', name: 'x', text: 'y' });
      throw Error('boom');
    }), /boom/);
    assert.equal(await store.transaction(tx => tx.get('acme', 'sources', 'rolled-back')), null);
  } finally { await store.close(); }
});

test('postgres: row-level security enforces tenant isolation for a non-superuser role', { skip }, async () => {
  await reset();
  const admin = new pg.Pool({ connectionString });
  let restrictedUrl;
  try {
    await admin.query(`DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_rls_test') THEN
        CREATE ROLE contextodian_rls_test LOGIN PASSWORD 'rls_test_pw' NOSUPERUSER NOBYPASSRLS;
      END IF; END $$;`);
    await admin.query('GRANT USAGE ON SCHEMA public TO contextodian_rls_test');
    await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON
      contextodian_records, contextodian_intents, contextodian_api_keys TO contextodian_rls_test`);
    const url = new URL(connectionString);
    url.username = 'contextodian_rls_test';
    url.password = 'rls_test_pw';
    restrictedUrl = url.toString();
  } finally { await admin.end(); }

  const owner = await createPgStore({ connectionString });
  await owner.transaction(async tx => {
    await tx.insert('acme', 'sources', { id: 'a1', name: 'acme', text: 'Acme text' });
    await tx.insert('globex', 'sources', { id: 'g1', name: 'globex', text: 'Globex text' });
  });
  await owner.close();

  const restricted = await createPgStore({ connectionString: restrictedUrl });
  try {
    // Through the store both tenants see only their own rows.
    assert.deepEqual((await restricted.transaction(tx => tx.list('acme', 'sources'))).map(x => x.id), ['a1']);
    assert.deepEqual((await restricted.transaction(tx => tx.list('globex', 'sources'))).map(x => x.id), ['g1']);

    // Raw SQL as the application role: the database itself refuses to show rows without a tenant setting.
    const raw = new pg.Client({ connectionString: restrictedUrl });
    await raw.connect();
    try {
      assert.equal((await raw.query('SELECT count(*)::int AS n FROM contextodian_records')).rows[0].n, 0);
      await raw.query('BEGIN');
      await raw.query("SELECT set_config('contextodian.tenant_id', 'acme', true)");
      assert.equal((await raw.query('SELECT count(*)::int AS n FROM contextodian_records')).rows[0].n, 1);
      await assert.rejects(raw.query(
        `INSERT INTO contextodian_records (tenant_id, collection, id, doc)
         VALUES ('globex', 'sources', 'forged', '{}')`), /row-level security/);
      await raw.query('ROLLBACK');
    } finally { await raw.end(); }
  } finally { await restricted.close(); }
});

test('postgres: the nonce unique index makes replay protection durable', { skip }, async () => {
  await reset();
  const store = await createPgStore({ connectionString });
  try {
    const record = (id, nonce) => ({ id, tenant_id: 'acme', state: 'ADMITTED', admitted_at: new Date().toISOString(),
      intent: { agent_id: 'agent-1', nonce, source_ids: ['s1'] }, snapshots: [], events: [] });
    await store.transaction(tx => tx.insertIntent('acme', record('i1', 'nonce-000000000001')));
    // Same nonce, different intent id: the unique index refuses it in any process.
    await assert.rejects(store.transaction(tx => tx.insertIntent('acme', record('i2', 'nonce-000000000001'))),
      /Replay detected/);
    assert.equal((await store.transaction(tx => tx.listIntents('acme'))).length, 1);
    // A different tenant may use the same nonce.
    await store.transaction(tx => tx.insertIntent('globex', record('i3', 'nonce-000000000001')));
    // A second connection to the same database sees the same rows.
    const second = await createPgStore({ connectionString });
    try {
      assert.equal((await second.transaction(tx => tx.listIntents('globex'))).length, 1);
      await assert.rejects(second.transaction(tx => tx.insertIntent('acme', record('i4', 'nonce-000000000001'))),
        /Replay detected/);
    } finally { await second.close(); }
  } finally { await store.close(); }
});

test('postgres: concurrent HTTP admission and execution stay one-time', { skip }, async () => {
  await reset();
  const store = await createPgStore({ connectionString });
  const app = await startApp({ store });
  try {
    const source = await app.request('/v1/sources',
      { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents',
      { body: { name: 'pg-concurrency', public_key: publicKey.export({ format: 'jwk' }) } });
    const body = signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey });

    const admitted = await Promise.all(Array.from({ length: 4 }, () => app.request('/v2/intents', { body })));
    assert.deepEqual(admitted.map(r => r.status).sort(), [200, 409, 409, 409]);
    const intentId = admitted.find(r => r.status === 200).data.id;

    const executed = await Promise.all(Array.from({ length: 4 }, () =>
      app.request('/v2/context', { body: { intent_id: intentId } })));
    assert.deepEqual(executed.map(r => r.status).sort(), [200, 409, 409, 409]);
    const winner = executed.find(r => r.status === 200).data;
    assert.equal(winner.state, 'VERIFIED');
    assert.equal(winner.verification.signed_receipt, true);

    const verified = await app.request('/v2/receipts/' + intentId + '/verify');
    assert.equal(verified.data.verification.ok, true);
    assert.equal(verified.data.verification.checks.server_attestation, true);
  } finally { await app.close(); await store.close(); }
});

test('postgres: two server processes share one nonce claim and one execution', { skip }, async () => {
  await reset();
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-mp-'));
  const key = 'multiprocess-test-' + randomUUID();
  const ports = [await freePort(), await freePort()];
  const children = ports.map(port => spawn(process.execPath, ['src/server.js'], {
    cwd: backendRoot, stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, DATABASE_URL: connectionString, DATA_DIR: dataDir, PORT: String(port),
      CONTEXTODIAN_API_KEY: key, CONTEXTODIAN_RATE_LIMIT_PER_MIN: '1000',
      CONTEXTODIAN_ALLOW_PRIVILEGED_DB: '1' } // the test database user is a superuser
  }));
  let stderr = '';
  children.forEach(child => child.stderr.on('data', chunk => { stderr += chunk.toString().slice(0, 500); }));
  const hosts = ports.map(port => 'http://127.0.0.1:' + port);
  const request = async (host, path, body) => {
    const response = await fetch(host + path, { method: body ? 'POST' : 'GET',
      headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + key },
      body: body ? JSON.stringify(body) : undefined });
    return { status: response.status, data: await response.json() };
  };
  try {
    for (const host of hosts) {
      let healthy = false;
      for (let i = 0; i < 100; i++) {
        try { if ((await fetch(host + '/health')).ok) { healthy = true; break; } } catch {}
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.equal(healthy, true, 'server process did not start: ' + stderr);
    }
    const source = await request(hosts[0], '/v1/sources',
      { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await request(hosts[1], '/v2/agents',
      { name: 'multi-process', public_key: publicKey.export({ format: 'jwk' }) });
    const body = signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey });

    // The same signed intent arrives at both processes at the same time.
    const admitted = await Promise.all([request(hosts[0], '/v2/intents', body), request(hosts[1], '/v2/intents', body)]);
    assert.deepEqual(admitted.map(r => r.status).sort(), [200, 409]);
    const intentId = admitted.find(r => r.status === 200).data.id;

    // The same admitted intent is executed on both processes at the same time.
    const executed = await Promise.all([request(hosts[0], '/v2/context', { intent_id: intentId }),
      request(hosts[1], '/v2/context', { intent_id: intentId })]);
    assert.deepEqual(executed.map(r => r.status).sort(), [200, 409]);
    const verified = await request(hosts[1], '/v2/receipts/' + intentId + '/verify');
    assert.equal(verified.data.verification.ok, true);
    assert.equal(verified.data.verification.signed_receipt, true);
    // Both processes appended audit events; the tenant chain must be one sequence.
    const audit = await request(hosts[0], '/v2/audit?limit=500');
    assert.equal(audit.data.chain.ok, true);
    assert.deepEqual(audit.data.events.map(e => e.seq), audit.data.events.map((_, i) => i + 1));
    assert.equal(audit.data.head.seq, audit.data.events.length);
  } finally {
    for (const child of children) child.kill('SIGTERM');
  }
});

test('postgres: JSON state migrates losslessly, is idempotent and rolls back on failure', { skip }, async () => {
  await reset();
  const dir = mkdtempSync(join(tmpdir(), 'contextodian-migrate-'));
  const jsonStore = createJsonStore({ dataDir: dir, defaultTenant: 'default' });
  const jsonApp = await startApp({ store: jsonStore, dataDir: dir });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  try {
    const source = await jsonApp.request('/v1/sources',
      { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
    const run = await jsonApp.request('/v1/context', { body: { task: 'Retry with backoff' } });
    await jsonApp.request('/v1/marketplace', { body: { name: 'pack', run_id: run.data.id } });
    const agent = await jsonApp.request('/v2/agents',
      { body: { name: 'migrate', public_key: publicKey.export({ format: 'jwk' }) } });
    const admitted = await jsonApp.request('/v2/intents',
      { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
    await jsonApp.request('/v2/context', { body: { intent_id: admitted.data.id } });
    await jsonApp.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read'] } });
  } finally { await jsonApp.close(); }

  const state = validateJsonState(JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8')));
  const store = await createPgStore({ connectionString });
  try {
    const dry = await migrateJsonState({ state, store, dryRun: true });
    assert.equal(dry.dryRun, true);
    assert.equal((await store.transaction(tx => tx.list('default', 'sources'))).length, 0);

    const result = await migrateJsonState({ state, store });
    assert.deepEqual(result.counts.sources, { inserted: 1, skipped: 0 });
    assert.deepEqual(result.counts.intents, { inserted: 1, skipped: 0 });
    assert.deepEqual(result.counts.api_keys, { inserted: 1, skipped: 0 });

    // Lossless: every migrated document equals its JSON source.
    assert.deepEqual(await store.transaction(tx => tx.list('default', 'sources')), state.sources);
    assert.deepEqual(await store.transaction(tx => tx.list('default', 'runs')), state.runs);
    assert.deepEqual(await store.transaction(tx => tx.list('default', 'marketplace')), state.marketplace);
    assert.deepEqual(await store.transaction(tx => tx.listAgents('default')), state.trust_agents);
    assert.deepEqual(await store.transaction(tx => tx.listIntents('default')), state.intents);
    const keys = await store.transaction(tx => tx.listApiKeys('acme'));
    assert.equal(keys.length, 1);
    assert.equal(keys[0].key_hash, state.api_keys[0].key_hash);

    // Idempotent: a second run inserts nothing.
    const again = await migrateJsonState({ state, store });
    assert.deepEqual(again.counts.sources, { inserted: 0, skipped: 1 });
    assert.deepEqual(again.counts.intents, { inserted: 0, skipped: 1 });

    // The CLI reports the same counts.
    const cli = await new Promise(resolve => execFile(process.execPath,
      ['scripts/migrate-json-to-pg.mjs', '--state', join(dir, 'state.json'), '--database-url', connectionString],
      { cwd: backendRoot }, (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr })));
    assert.equal(cli.code, 0, cli.stderr);
    assert.equal(JSON.parse(cli.stdout).source_modified, false);
  } finally { await store.close(); }

  // Rollback: a failure part-way through leaves the database empty.
  await reset();
  const store2 = await createPgStore({ connectionString });
  try {
    let calls = 0;
    const flaky = {
      kind: 'postgres',
      transaction: work => store2.transaction(tx => {
        const wrapped = { ...tx, insert: async (...args) => {
          calls += 1;
          if (calls === 2) throw Error('simulated migration failure');
          return tx.insert(...args);
        } };
        return work(wrapped);
      }),
      close: async () => {}
    };
    await assert.rejects(migrateJsonState({ state, store: flaky }), /simulated migration failure/);
    assert.equal((await store2.transaction(tx => tx.list('default', 'sources'))).length, 0);
    assert.equal((await store2.transaction(tx => tx.listIntents('default'))).length, 0);
    // The source file is untouched by the failed run.
    assert.equal(validateJsonState(JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8'))).sources.length, 1);
  } finally { await store2.close(); }
});

test('postgres: tenant API keys are isolated and the intent survives a server restart', { skip }, async () => {
  await reset();
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-pg-'));
  const store = await createPgStore({ connectionString });
  const app = await startApp({ store, dataDir });
  let intentId;
  try {
    const minted = await app.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'bot',
      scopes: ['sources:read', 'sources:write', 'trust:agents', 'trust:admit', 'trust:execute', 'trust:read'] } });
    const acmeKey = minted.data.key;
    const source = await app.request('/v1/sources', { key: acmeKey,
      body: { name: 'acme doc', text: Array(60).fill('Retry with backoff.').join('\n') } });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents', { key: acmeKey,
      body: { name: 'acme-agent', public_key: publicKey.export({ format: 'jwk' }) } });
    const admitted = await app.request('/v2/intents', { key: acmeKey,
      body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
    assert.equal(admitted.status, 200);
    intentId = admitted.data.id;
    assert.deepEqual((await app.request('/v1/sources')).data, []); // default tenant sees nothing
    assert.equal((await app.request('/v2/receipts/' + intentId + '/verify')).status, 404);
    const executed = await app.request('/v2/context', { key: acmeKey, body: { intent_id: intentId } });
    assert.equal(executed.status, 200);
  } finally { await app.close(); await store.close(); }

  // A fresh store and app instance (same database, same key directory) still verifies the receipt.
  const store2 = await createPgStore({ connectionString });
  const app2 = await startApp({ store: store2, dataDir });
  try {
    const minted = await app2.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'reader',
      scopes: ['trust:read'] } });
    const verified = await app2.request('/v2/receipts/' + intentId + '/verify', { key: minted.data.key });
    assert.equal(verified.status, 200);
    assert.equal(verified.data.state, 'VERIFIED');
    assert.equal(verified.data.verification.ok, true);
    assert.equal(verified.data.verification.signed_receipt, true);
  } finally { await app2.close(); await store2.close(); }
});


test('postgres: migrations and grants run as the owner role; the runtime role is validated', { skip }, async () => {
  await reset();
  const admin = new pg.Pool({ connectionString });
  try {
    await admin.query(`DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_runtime_test') THEN
        CREATE ROLE contextodian_runtime_test LOGIN PASSWORD 'runtime_pw' NOSUPERUSER NOBYPASSRLS;
      END IF; END $$;`);
  } finally { await admin.end(); }

  // The owner role applies migrations and grants the runtime role its table privileges.
  const migrated = await runMigrations({ adminUrl: connectionString, appRole: 'contextodian_runtime_test' });
  assert.equal(Array.isArray(migrated.applied), true);
  assert.equal(migrated.granted_role, 'contextodian_runtime_test');

  // The superuser connection is rejected by the privilege check.
  const superPool = new pg.Pool({ connectionString });
  try {
    const check = await checkRuntimePrivileges(superPool);
    assert.equal(check.ok, false);
    assert.match(check.reason, /superuser or has BYPASSRLS/);
  } finally { await superPool.end(); }
  await assert.rejects(createPgStore({ connectionString, validatePrivileges: true }),
    /Database privilege check failed/);

  // The restricted runtime role passes the check and can read and write its tenant's rows.
  const url = new URL(connectionString);
  url.username = 'contextodian_runtime_test';
  url.password = 'runtime_pw';
  const store = await createPgStore({ connectionString: url.toString(), validatePrivileges: true });
  try {
    const check = await checkRuntimePrivileges(new pg.Pool({ connectionString: url.toString() }));
    assert.equal(check.ok, true);
    assert.equal(check.role, 'contextodian_runtime_test');
    await store.transaction(tx => tx.insert('acme', 'sources', { id: 'rt1', name: 'doc', text: 'Retry.' }));
    assert.deepEqual((await store.transaction(tx => tx.list('acme', 'sources'))).map(x => x.id), ['rt1']);
  } finally { await store.close(); }
});

test('postgres: server refuses to start with a privileged database role and runs with split roles', { skip }, async () => {
  await reset();
  const admin = new pg.Pool({ connectionString });
  try {
    await admin.query(`DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_runtime_test') THEN
        CREATE ROLE contextodian_runtime_test LOGIN PASSWORD 'runtime_pw' NOSUPERUSER NOBYPASSRLS;
      END IF; END $$;`);
  } finally { await admin.end(); }
  const url = new URL(connectionString);
  url.username = 'contextodian_runtime_test';
  url.password = 'runtime_pw';
  const runtimeUrl = url.toString();
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-roles-'));
  const key = 'roles-test-' + randomUUID();

  const spawnServer = async (env) => {
    const port = await freePort();
    const child = spawn(process.execPath, ['src/server.js'], { cwd: backendRoot, stdio: ['ignore', 'ignore', 'pipe'],
      env: { ...process.env, DATA_DIR: dataDir, PORT: String(port), CONTEXTODIAN_API_KEY: key, ...env } });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk.toString().slice(0, 2000); });
    return { child, host: 'http://127.0.0.1:' + port, stderr: () => stderr };
  };

  // A superuser runtime role is refused.
  const privileged = await spawnServer({ DATABASE_URL: connectionString });
  const privilegedExit = await new Promise(resolve => {
    if (privileged.child.exitCode !== null) return resolve(privileged.child.exitCode);
    privileged.child.on('exit', code => resolve(code));
    setTimeout(() => { privileged.child.kill('SIGTERM'); resolve('still-running'); }, 8000);
  });
  assert.notEqual(privilegedExit, 0);
  assert.match(privileged.stderr(), /privilege check failed/i);
  assert.equal(await waitForHealth(privileged.host, 300), false);

  // Split roles: the owner URL runs migrations, the restricted role serves requests.
  const running = await spawnServer({ DATABASE_URL: runtimeUrl,
    CONTEXTODIAN_MIGRATION_DATABASE_URL: connectionString, CONTEXTODIAN_APP_ROLE: 'contextodian_runtime_test' });
  try {
    assert.equal(await waitForHealth(running.host), true, running.stderr());
    const created = await fetch(running.host + '/v1/sources', { method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + key },
      body: JSON.stringify({ name: 'doc', text: 'Retry with backoff.' }) });
    assert.equal(created.status, 201);
    const listed = await (await fetch(running.host + '/v1/sources',
      { headers: { Authorization: 'Bearer ' + key } })).json();
    assert.equal(listed.length, 1);
    const health = await (await fetch(running.host + '/health')).json();
    assert.equal(health.storage, 'postgres');
  } finally { running.child.kill('SIGTERM'); }
});


test('postgres: privilege validation rejects escalation paths and unqualified tables', { skip }, async () => {
  await reset();
  const admin = new pg.Pool({ connectionString });
  const urlFor = (role, password) => {
    const url = new URL(connectionString);
    url.username = role;
    url.password = password;
    return url.toString();
  };
  const check = async (role, password, options) => {
    const pool = new pg.Pool({ connectionString: urlFor(role, password) });
    try { return await checkRuntimePrivileges(pool, options); } finally { await pool.end(); }
  };
  try {
    await admin.query(`DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_bypassrls_test') THEN
        CREATE ROLE contextodian_bypassrls_test LOGIN PASSWORD 'pw' NOSUPERUSER BYPASSRLS;
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_member_test') THEN
        CREATE ROLE contextodian_member_test LOGIN PASSWORD 'pw' NOSUPERUSER NOBYPASSRLS;
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_createrole_test') THEN
        CREATE ROLE contextodian_createrole_test LOGIN PASSWORD 'pw' NOSUPERUSER NOBYPASSRLS CREATEROLE;
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextodian_owner_test') THEN
        CREATE ROLE contextodian_owner_test LOGIN PASSWORD 'pw' NOSUPERUSER NOBYPASSRLS;
      END IF;
    END $$;`);
    await admin.query('GRANT contextodian_bypassrls_test TO contextodian_member_test');
  } finally { await admin.end(); }

  // A role that has BYPASSRLS itself.
  const bypass = await check('contextodian_bypassrls_test', 'pw');
  assert.equal(bypass.ok, false);
  assert.match(bypass.reason, /BYPASSRLS/);

  // A role that inherits BYPASSRLS through membership.
  const member = await check('contextodian_member_test', 'pw');
  assert.equal(member.ok, false);
  assert.match(member.reason, /inherits privileges from: contextodian_bypassrls_test/);

  // A role that could grant itself a bypassing role.
  const createrole = await check('contextodian_createrole_test', 'pw');
  assert.equal(createrole.ok, false);
  assert.match(createrole.reason, /CREATEROLE/);

  // The owner of a tenant table could disable row-level security.
  const owner = new pg.Pool({ connectionString });
  try {
    await owner.query('ALTER TABLE contextodian_records OWNER TO contextodian_owner_test');
    const owned = await check('contextodian_owner_test', 'pw');
    assert.equal(owned.ok, false);
    assert.match(owned.reason, /owns tenant tables \(contextodian_records\)/);
    await owner.query('ALTER TABLE contextodian_records OWNER TO CURRENT_USER');
  } finally { await owner.end(); }

  // Tables are resolved schema-qualified, not through search_path.
  const wrongSchema = await check('contextodian_runtime_test', 'runtime_pw', { schema: 'not_the_schema' });
  assert.equal(wrongSchema.ok, false);
  assert.match(wrongSchema.reason, /missing from schema "not_the_schema"/);
});


test('postgres: concurrent audit appends take distinct sequence numbers', { skip }, async () => {
  await reset();
  const store = await createPgStore({ connectionString });
  try {
    // 12 transactions append at the same time; each must take a different seq.
    const events = await Promise.all(Array.from({ length: 12 }, (_, i) => store.transaction(tx =>
      appendAudit(tx, 'acme', { actor: 'test', action: 'test.event', detail: { i } }))));
    assert.deepEqual(events.map(e => e.seq).sort((a, b) => a - b),
      Array.from({ length: 12 }, (_, i) => i + 1));
    const list = await store.transaction(tx => tx.auditList('acme', { after: 0, limit: 100 }));
    assert.equal(list.length, 12);
    assert.equal(verifyAuditChain(list, 'acme').ok, true);
    assert.equal((await store.transaction(tx => tx.auditHead('acme'))).seq, 12);
    // A second tenant has its own independent chain.
    await store.transaction(tx => appendAudit(tx, 'globex', { actor: 'test', action: 'test.event' }));
    assert.equal((await store.transaction(tx => tx.auditHead('globex'))).seq, 1);
    assert.equal((await store.transaction(tx => tx.auditHead('acme'))).seq, 12);
  } finally { await store.close(); }
});


test('postgres: backup and restore reproduce the database and reject a tampered backup', { skip }, async () => {
  await reset();
  const dataDir = mkdtempSync(join(tmpdir(), 'contextodian-backup-'));
  const store = await createPgStore({ connectionString });
  const app = await startApp({ store, dataDir });
  try {
    const source = await app.request('/v1/sources',
      { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents',
      { body: { name: 'backup', public_key: publicKey.export({ format: 'jwk' }) } });
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
    const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    assert.equal(executed.data.state, 'VERIFIED');
    assert.equal((await app.request('/v2/audit/checkpoint', { body: {} })).status, 200);
    await app.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read'] } });
  } finally { await app.close(); }

  const backup = await createBackup({ adminUrl: connectionString });
  assert.equal(backup.protocol, 'contextodian/pg-backup/v1');
  assert.ok(backup.counts.contextodian_records >= 2, 'records backed up');
  assert.equal(backup.counts.contextodian_intents, 1);
  assert.ok(backup.counts.contextodian_audit_events >= 3);
  assert.equal(backup.counts.contextodian_audit_checkpoints, 1);
  assert.equal(verifyBackup(backup), true);

  // Simulate loss of the database contents.
  const pool = new pg.Pool({ connectionString });
  try {
    await pool.query(`TRUNCATE contextodian_records, contextodian_intents, contextodian_api_keys,
      contextodian_audit_events, contextodian_audit_heads, contextodian_audit_checkpoints`);
  } finally { await pool.end(); }
  const empty = await createPgStore({ connectionString });
  assert.equal((await empty.transaction(tx => tx.list('default', 'sources'))).length, 0);
  await empty.close();

  const restored = await restoreBackup({ adminUrl: connectionString, backup });
  assert.deepEqual(restored.restored, backup.counts);

  const after = await createPgStore({ connectionString });
  try {
    const sources = await after.transaction(tx => tx.list('default', 'sources'));
    assert.equal(sources.length, 1);
    const intents = await after.transaction(tx => tx.listIntents('default'));
    assert.equal(intents.length, 1);
    assert.equal(intents[0].state, 'VERIFIED');
    assert.ok(intents[0].attestation?.signature, 'signed receipt survives the restore');
    const events = await after.transaction(tx => tx.auditList('default', { after: 0, limit: 1000 }));
    assert.equal(verifyAuditChain(events, 'default').ok, true);
    assert.equal((await after.transaction(tx => tx.auditListCheckpoints('default'))).length, 1);
  } finally { await after.close(); }

  // A backup whose contents no longer match its checksum is refused.
  const tampered = structuredClone(backup);
  tampered.tables.contextodian_records[0].doc.name = 'tampered';
  assert.equal(verifyBackup(tampered), false);
  await assert.rejects(restoreBackup({ adminUrl: connectionString, backup: tampered }), /checksum/);

  // CLI round trip against the same database.
  const dir = mkdtempSync(join(tmpdir(), 'contextodian-backup-cli-'));
  const file = join(dir, 'backup.json');
  const run = args => new Promise(resolve => execFile(process.execPath, args, { cwd: backendRoot },
    (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr })));
  const dumped = await run(['scripts/pg-backup.mjs', '--database-url', connectionString, '--out', file]);
  assert.equal(dumped.code, 0, dumped.stderr);
  const restoredCli = await run(['scripts/pg-restore.mjs', '--database-url', connectionString, '--in', file]);
  assert.equal(restoredCli.code, 0, restoredCli.stderr);
  assert.equal(JSON.parse(restoredCli.stdout).restored.contextodian_intents, 1);
});

test('backup refuses missing tables or inconsistent counts',()=>{
  assert.equal(verifyBackup({protocol:'contextodian/pg-backup/v1',tables:{},counts:{},sha256:'fake'}),false);
  assert.equal(verifyBackup({protocol:'contextodian/pg-backup/v1',tables:null}),false);
});
