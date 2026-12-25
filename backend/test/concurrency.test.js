import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { startApp, signedIntent } from './support/fixture.mjs';

async function setupAgent(app) {
  const source = await app.request('/v1/sources',
    { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = await app.request('/v2/agents',
    { body: { name: 'concurrency', public_key: publicKey.export({ format: 'jwk' }) } });
  return { source: source.data, agent: agent.data, privateKey };
}

test('concurrent admissions of the same nonce admit exactly one intent', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await setupAgent(app);
    const body = signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey });
    const results = await Promise.all(Array.from({ length: 4 }, () => app.request('/v2/intents', { body })));
    assert.deepEqual(results.map(r => r.status).sort(), [200, 409, 409, 409]);
    const stored = await app.store.transaction(tx => tx.listIntents('default'));
    assert.equal(stored.length, 1);
  } finally { await app.close(); }
});

test('concurrent execution of one admitted intent runs it exactly once', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await setupAgent(app);
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey }) });
    assert.equal(admitted.status, 200);
    const results = await Promise.all(Array.from({ length: 4 }, () =>
      app.request('/v2/context', { body: { intent_id: admitted.data.id } })));
    assert.deepEqual(results.map(r => r.status).sort(), [200, 409, 409, 409]);
    const verified = await app.request('/v2/receipts/' + admitted.data.id + '/verify');
    assert.equal(verified.data.state, 'VERIFIED');
    assert.equal(verified.data.verification.ok, true);
    const proofs = await app.request('/v2/receipts');
    assert.equal(proofs.data.filter(x => x.id === admitted.data.id).length, 1);
  } finally { await app.close(); }
});

test('parallel context writes are serialized and none are lost', async () => {
  const app = await startApp();
  try {
    await app.request('/v1/sources', { body: { name: 'doc', text: 'Retry with backoff.' } });
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) =>
      app.request('/v1/context', { body: { task: 'Retry with backoff ' + i } })));
    assert.equal(results.every(r => r.status === 200), true);
    const runs = await app.request('/v1/runs');
    assert.equal(runs.data.length, 12);
    assert.equal(new Set(runs.data.map(r => r.id)).size, 12);
  } finally { await app.close(); }
});

test('failed trust-state persistence leaves the intent usable and not admitted', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await setupAgent(app);
    const body = signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey });
    const original = app.store.transaction;
    app.store.transaction = async () => { throw Error('disk full'); };
    assert.equal((await app.request('/v2/intents', { body })).status, 500);
    app.store.transaction = original;
    // Nothing was admitted by the failed attempt: the same signed intent is still fresh.
    assert.equal((await app.request('/v2/intents', { body })).status, 200);
    assert.equal((await app.store.transaction(tx => tx.listIntents('default'))).length, 1);
  } finally { await app.close(); }
});
