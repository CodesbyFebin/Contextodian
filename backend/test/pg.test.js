import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { createPgStore } from '../src/storage/pg-store.js';
import { startApp, signedIntent } from './support/fixture.mjs';

// Real PostgreSQL tests. They run when DATABASE_URL (or CONTEXTODIAN_TEST_DATABASE_URL)
// points at a disposable database; otherwise the suite reports them as skipped.
const connectionString = process.env.CONTEXTODIAN_TEST_DATABASE_URL || process.env.DATABASE_URL;
const skip = connectionString ? false : 'DATABASE_URL not set; PostgreSQL tests skipped';
const migration = readFileSync(new URL('../src/storage/migrations/001_init.sql', import.meta.url), 'utf8');

async function reset() {
  const pool = new pg.Pool({ connectionString });
  try {
    await pool.query(migration);
    await pool.query('TRUNCATE contextodian_records, contextodian_intents, contextodian_api_keys');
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

  // A fresh store and app instance (same database) still verify the receipt.
  // The signing key lives in dataDir, so the restarted process signs and verifies with the same identity.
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
