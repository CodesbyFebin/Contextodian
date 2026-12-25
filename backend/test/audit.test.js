import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { startApp, signedIntent } from './support/fixture.mjs';
import { verifyAuditChain } from '../src/audit.js';

async function runFlow(app) {
  const source = await app.request('/v1/sources',
    { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = await app.request('/v2/agents',
    { body: { name: 'audit', public_key: publicKey.export({ format: 'jwk' }) } });
  const admitted = await app.request('/v2/intents',
    { body: signedIntent({ agentId: agent.data.id, sourceIds: [source.data.id], privateKey }) });
  const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
  assert.equal(executed.status, 200);
  await app.request('/v2/server-keys/rotate', { body: {} });
  return { intentId: admitted.data.id };
}

test('audit log is hash-chained and records security-relevant actions', async () => {
  const app = await startApp();
  try {
    const { intentId } = await runFlow(app);
    const audit = await app.request('/v2/audit');
    assert.equal(audit.status, 200);
    assert.equal(audit.data.chain.ok, true);
    assert.equal(audit.data.chain.count, audit.data.events.length);
    const actions = audit.data.events.map(e => e.action);
    for (const expected of ['intent.admitted', 'intent.executed', 'server_key.rotated'])
      assert.ok(actions.includes(expected), 'missing audit action ' + expected);
    const executed = audit.data.events.find(e => e.action === 'intent.executed');
    assert.equal(executed.subject, intentId);
    assert.equal(executed.actor, 'workspace-admin');
    // sequence is contiguous from 1 and every event links to the previous hash
    assert.deepEqual(audit.data.events.map(e => e.seq), audit.data.events.map((_, i) => i + 1));
    assert.equal(audit.data.events[0].prev_hash, '0'.repeat(64));
  } finally { await app.close(); }
});

test('tampering with an audit event breaks the chain', async () => {
  const app = await startApp();
  try {
    await runFlow(app);
    const events = await app.store.transaction(tx => tx.list('default', 'audit_events'));
    assert.equal(verifyAuditChain(events).ok, true);

    // Edit one event's detail: the stored hash no longer matches.
    const target = events.find(e => e.action === 'intent.executed');
    await app.store.transaction(async tx => {
      await tx.remove('default', 'audit_events', target.id);
      await tx.insert('default', 'audit_events', { ...target, detail: { state: 'VERIFIED', edited: true } });
    });
    let audit = await app.request('/v2/audit');
    assert.equal(audit.data.chain.ok, false);
    assert.match(audit.data.chain.reason, /hash mismatch/);

    // Delete an event: the sequence has a gap.
    await app.store.transaction(tx => tx.remove('default', 'audit_events', target.id));
    audit = await app.request('/v2/audit');
    assert.equal(audit.data.chain.ok, false);
    assert.match(audit.data.chain.reason, /sequence gap/);
  } finally { await app.close(); }
});

test('audit events are tenant-scoped', async () => {
  const app = await startApp();
  try {
    await runFlow(app);
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['trust:read'] } });
    const acme = await app.request('/v2/audit', { key: minted.data.key });
    assert.equal(acme.status, 200);
    assert.deepEqual(acme.data.events, []);
    assert.equal(acme.data.chain.ok, true);
    assert.equal((await app.request('/v2/audit')).data.events.length > 0, true);
  } finally { await app.close(); }
});
