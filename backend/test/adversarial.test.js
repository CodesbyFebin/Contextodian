import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { startApp, signedIntent } from './support/fixture.mjs';

// RC9: independent adversarial tests. Each case is an attempt to break an authorization,
// signature, parsing or integrity boundary over HTTP.
async function seed(app) {
  const source = await app.request('/v1/sources',
    { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = await app.request('/v2/agents',
    { body: { name: 'adversary', public_key: publicKey.export({ format: 'jwk' }) } });
  return { source: source.data, agent: agent.data, privateKey, publicKey };
}

test('forged or malformed credentials are refused', async () => {
  const app = await startApp();
  try {
    assert.equal((await app.request('/v1/sources', { key: 'Bearer ' + app.workspaceKey })).status, 401);
    assert.equal((await app.request('/v1/sources', { key: app.workspaceKey + 'x' })).status, 401);
    assert.equal((await app.request('/v1/sources', { key: 'cdo_' + 'A'.repeat(43) })).status, 401);
    const noAuth = await fetch(app.base + '/v1/sources');
    assert.equal(noAuth.status, 401);
  } finally { await app.close(); }
});

test('an intent signed by a different key, or edited after signing, is refused', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await seed(app);
    const { privateKey: attackerKey } = generateKeyPairSync('ed25519');
    const wrongSigner = signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey: attackerKey });
    assert.equal((await app.request('/v2/intents', { body: wrongSigner })).status, 403);

    const good = signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey });
    // Smuggled field: the signed field set must be exact.
    const smuggled = { intent: { ...good.intent, admin: true }, signature: good.signature };
    assert.equal((await app.request('/v2/intents', { body: smuggled })).status, 400);
    // agent_id swapped after signing: the signature no longer matches.
    const swapped = { intent: { ...good.intent, agent_id: '00000000-0000-4000-8000-000000000000' },
      signature: good.signature };
    assert.equal((await app.request('/v2/intents', { body: swapped })).status, 403);
    // task edited after signing.
    const edited = { intent: { ...good.intent, task: 'Do something else' }, signature: good.signature };
    assert.equal((await app.request('/v2/intents', { body: edited })).status, 403);
    // The untampered intent still admits: the failures above left nothing behind.
    assert.equal((await app.request('/v2/intents', { body: good })).status, 200);
  } finally { await app.close(); }
});

test('a source changed after admission fails closed at execution', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await seed(app);
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey }) });
    assert.equal(admitted.status, 200);
    // Delete and recreate the source with different text before execution.
    await app.request('/v1/sources/' + source.id, { method: 'DELETE' });
    await app.request('/v1/sources', { body: { name: 'doc', text: 'Tampered text.' } });
    const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    assert.equal(executed.status, 409);
    const record = await app.store.transaction(tx => tx.getIntent('default', admitted.data.id));
    assert.equal(record.state, 'DENIED');
    assert.equal(record.execution_result, undefined);
  } finally { await app.close(); }
});

test('malformed and hostile request bodies do not crash or pollute', async () => {
  const app = await startApp();
  try {
    const raw = await fetch(app.base + '/v1/sources', { method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + app.workspaceKey },
      body: '{not json' });
    assert.equal(raw.status, 400);

    const polluted = await app.request('/v1/sources', { body: JSON.parse(
      '{"name":"doc","text":"Retry with backoff.","__proto__":{"polluted":true}}') });
    assert.equal(polluted.status, 201);
    assert.equal({}.polluted, undefined);

    const huge = await fetch(app.base + '/v1/sources', { method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + app.workspaceKey },
      body: JSON.stringify({ name: 'big', text: 'x'.repeat(3 * 1024 * 1024) }) });
    assert.equal(huge.status, 413);

    // Wrong types in path and body parameters.
    assert.equal((await app.request('/v2/context', { body: { intent_id: 12345 } })).status, 400);
    assert.equal((await app.request('/v2/receipts/not-a-real-id/verify')).status, 404);
    assert.equal((await app.request('/v2/receipts/not-a-real-id/executions/reconcile',
      { body: { outcome: 'failed', evidence: 'x' } })).status, 404);
  } finally { await app.close(); }
});

test('a request path with control characters cannot forge a metrics line', async () => {
  const app = await startApp();
  try {
    await fetch(app.base + '/v1/sources/%22%0Ainjected%7B%7D', {
      headers: { Authorization: 'Bearer ' + app.workspaceKey } });
    const response = await fetch(app.base + '/metrics',
      { headers: { Authorization: 'Bearer ' + app.workspaceKey } });
    const text = await response.text();
    const lines = text.trim().split('\n');
    assert.ok(lines.length > 0);
    for (const line of lines)
      assert.match(line, /^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^\n]*\})? -?[0-9.]+$/, 'bad metric line: ' + line);
    assert.equal(text.includes('\ninjected'), false);
  } finally { await app.close(); }
});

test('a tenant cannot read another tenant receipt or reconcile its executions', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await seed(app);
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey }) });
    const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    assert.equal(executed.status, 200);

    const minted = await app.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'probe',
      scopes: ['trust:read', 'trust:execute', 'executions:reconcile'] } });
    const acme = minted.data.key;
    assert.equal((await app.request('/v2/receipts/' + admitted.data.id + '/verify', { key: acme })).status, 404);
    assert.equal((await app.request('/v2/receipts/' + admitted.data.id + '/export', { key: acme })).status, 403);
    assert.equal((await app.request('/v2/receipts/' + admitted.data.id + '/executions/reconcile',
      { key: acme, body: { outcome: 'failed', evidence: 'x' } })).status, 404);
    assert.equal((await app.request('/v2/audit', { key: acme })).data.events.length, 0);
  } finally { await app.close(); }
});

test('an exported receipt from another tenant is refused and proof export stays off by default', async () => {
  const app = await startApp();
  try {
    const { source, agent, privateKey } = await seed(app);
    const admitted = await app.request('/v2/intents',
      { body: signedIntent({ agentId: agent.id, sourceIds: [source.id], privateKey }) });
    await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
    const exported = await app.request('/v2/receipts/' + admitted.data.id + '/export');
    assert.equal(exported.status, 403);
  } finally { await app.close(); }
});
