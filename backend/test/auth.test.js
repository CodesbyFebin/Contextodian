import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { startApp, signedIntent } from './support/fixture.mjs';

test('scoped API keys are tenant-bound, scope-limited and revocable', async () => {
  const app = await startApp();
  try {
    const minted = await app.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'ci-bot',
      scopes: ['sources:read', 'sources:write', 'context:engineer', 'runs:read'] } });
    assert.equal(minted.status, 201);
    const acmeKey = minted.data.key;
    assert.match(acmeKey, /^cdo_[A-Za-z0-9_-]{43}$/);
    // Only the hash is stored: the plaintext key never appears in state.json or key listings.
    assert.equal(readFileSync(join(app.dataDir, 'state.json'), 'utf8').includes(acmeKey), false);
    const listed = await app.request('/v1/api-keys?tenant=acme');
    assert.equal(listed.data.length, 1);
    assert.equal(listed.data[0].key_hash, undefined);
    assert.equal(listed.data[0].key_prefix, acmeKey.slice(0, 8));

    const source = await app.request('/v1/sources', { key: acmeKey,
      body: { name: 'acme doc', text: 'Retry with backoff.' } });
    assert.equal(source.status, 201);
    assert.equal(source.data.tenant_id, 'acme');

    // Out-of-scope operations are refused, not silently allowed.
    assert.equal((await app.request('/v1/api-keys', { key: acmeKey,
      body: { tenant: 'acme', subject: 'x', scopes: ['sources:read'] } })).status, 403);
    assert.equal((await app.request('/v2/agents', { key: acmeKey,
      body: { name: 'x', public_key: generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) } })).status, 403);
    assert.equal((await app.request('/v1/billing/usage', { key: acmeKey })).status, 403);

    // Tenant isolation: the default workspace neither sees nor deletes acme's records.
    assert.deepEqual((await app.request('/v1/sources')).data, []);
    assert.equal((await app.request('/v1/sources/' + source.data.id, { method: 'DELETE' })).status, 404);
    assert.deepEqual((await app.request('/v1/runs', { key: acmeKey })).data, []);
    // The default tenant's context run sees none of acme's sources.
    const run = await app.request('/v1/context', { body: { task: 'Retry with backoff' } });
    assert.equal(run.status, 200);
    assert.equal(run.data.pack.key_facts.length, 0);

    // A tenant cannot admit an intent against another tenant's source id.
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const agent = await app.request('/v2/agents', { body: { name: 'default-agent',
      public_key: publicKey.export({ format: 'jwk' }) } });
    const crossTenant = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
    assert.equal(crossTenant.status, 403);

    // Revocation takes effect on the next request.
    assert.equal((await app.request('/v1/api-keys/' + minted.data.id + '?tenant=acme', { method: 'DELETE' })).status, 200);
    assert.equal((await app.request('/v1/sources', { key: acmeKey })).status, 401);
  } finally { await app.close(); }
});

test('workspace key remains the tenant owner and unknown keys are rejected', async () => {
  const app = await startApp();
  try {
    const source = await app.request('/v1/sources', { body: { name: 'doc', text: 'Retry with backoff.' } });
    assert.equal(source.status, 201);
    assert.equal(source.data.tenant_id, 'default');
    assert.equal((await app.request('/v1/sources', { key: 'cdo_' + 'a'.repeat(43) })).status, 401);
    assert.equal((await app.request('/v1/sources', { key: '' })).status, 401);
    const key = await app.request('/v2/server-key');
    assert.equal(key.status, 200);
    assert.equal(key.data.signed_receipts, true);
    assert.match(key.data.key_id, /^[0-9a-f]{64}$/);
  } finally { await app.close(); }
});

test('rate limiting is per key, not one global counter', async () => {
  const app = await startApp({ rateLimitPerMinute: 3 });
  try {
    const first = await app.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read'] } });
    const acmeKey = first.data.key;
    for (let i = 0; i < 3; i++) assert.equal((await app.request('/v1/sources', { key: acmeKey })).status, 200);
    assert.equal((await app.request('/v1/sources', { key: acmeKey })).status, 429);
    // The exhausted key does not consume the workspace key's budget.
    assert.equal((await app.request('/v1/sources')).status, 200);
  } finally { await app.close(); }
});

test('internal failures return a generic error, not the exception message', async () => {
  const app = await startApp();
  try {
    const original = app.store.transaction;
    app.store.transaction = async () => { throw Error('SQLITE_SECRET_PATH /var/lib/contextodian/state.json'); };
    const failed = await app.request('/v1/sources', { body: { name: 'doc', text: 'text' } });
    assert.equal(failed.status, 500);
    assert.deepEqual(failed.data, { error: 'Internal server error' });
    app.store.transaction = original;
  } finally { await app.close(); }
});
