import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { startApp, signedIntent } from './support/fixture.mjs';

// RC7: regression tests that re-assert the historical security findings against the
// current code over HTTP. Each test names the finding it guards.
async function seed(app) {
  const source = await app.request('/v1/sources',
    { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = await app.request('/v2/agents',
    { body: { name: 'regression', public_key: publicKey.export({ format: 'jwk' }) } });
  return { source: source.data, agent: agent.data, privateKey };
}

test('C01/C02 — a scoped key cannot cross its tenant boundary or its scope', async () => {
  const app = await startApp();
  try {
    const { source } = await seed(app);
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read', 'sources:write', 'trust:agents', 'trust:admit', 'trust:read'] } });
    const acme = minted.data.key;
    assert.deepEqual((await app.request('/v1/sources', { key: acme })).data, []);
    assert.equal((await app.request('/v1/sources/' + source.id, { key: acme, method: 'DELETE' })).status, 404);
    // Out-of-scope route is refused, not silently allowed.
    assert.equal((await app.request('/v1/api-keys', { key: acme, body: { tenant: 'acme', subject: 'x', scopes: ['sources:read'] } })).status, 403);
    assert.equal((await app.request('/v1/billing/usage', { key: acme })).status, 403);
    // An intent that names another tenant's source id is refused.
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents', { key: acme,
      body: { name: 'acme-agent', public_key: publicKey.export({ format: 'jwk' }) } });
    const cross = await app.request('/v2/intents', { key: acme,
      body: signedIntent({ agentId: agent.data.id, sourceIds: [source.id], privateKey }) });
    assert.equal(cross.status, 403);
  } finally { await app.close(); }
});

test('C05 — receipts are server-signed and a tampered attestation fails verification', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await seed(app);
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey }) });
    const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    assert.equal(executed.data.state, 'VERIFIED');
    assert.ok(executed.data.attestation?.signature);
    const verified = await app.request('/v2/receipts/' + admitted.data.id + '/verify');
    assert.equal(verified.data.verification.checks.server_attestation, true);

    const record = await app.store.transaction(tx => tx.getIntent('default', admitted.data.id));
    record.attestation.signature = record.attestation.signature.replace(/^./, c => c === 'A' ? 'B' : 'A');
    await app.store.transaction(tx => tx.saveIntent('default', record));
    const tampered = await app.request('/v2/receipts/' + admitted.data.id + '/verify');
    assert.equal(tampered.data.verification.checks.server_attestation, false);
    assert.equal(tampered.data.verification.ok, false);
  } finally { await app.close(); }
});

test('C06 — a replayed signed intent is rejected and the nonce is single-use', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await seed(app);
    const body = signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey });
    assert.equal((await app.request('/v2/intents', { body })).status, 200);
    assert.equal((await app.request('/v2/intents', { body })).status, 409);
  } finally { await app.close(); }
});

test('C16 — an internal failure returns a generic 500 body, never the exception message', async () => {
  const app = await startApp();
  try {
    const original = app.store.transaction;
    app.store.transaction = async () => { throw Error('SECRET_PATH /var/lib/contextodian/state.json'); };
    const failed = await app.request('/v1/sources', { body: { name: 'doc', text: 'text' } });
    assert.equal(failed.status, 500);
    assert.deepEqual(failed.data, { error: 'Internal server error' });
    app.store.transaction = original;
  } finally { await app.close(); }
});

test('C10 — rate limiting is per key, so one exhausted key does not block another', async () => {
  const app = await startApp({ rateLimitPerMinute: 3 });
  try {
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read'] } });
    for (let i = 0; i < 3; i++) assert.equal((await app.request('/v1/sources', { key: minted.data.key })).status, 200);
    assert.equal((await app.request('/v1/sources', { key: minted.data.key })).status, 429);
    assert.equal((await app.request('/v1/sources')).status, 200);
  } finally { await app.close(); }
});
