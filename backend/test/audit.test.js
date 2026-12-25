import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startApp, signedIntent } from './support/fixture.mjs';
import { auditHash, verifyAuditChain, verifyAuditExport, verifyCheckpoint } from '../src/audit.js';
import { hash } from '../src/trust/protocol.js';

const verifier = fileURLToPath(new URL('../../cli/verify-audit.mjs', import.meta.url));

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

test('audit log is hash-chained, tenant-bound and records security-relevant actions', async () => {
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
    assert.equal(executed.version, 2);
    assert.deepEqual(audit.data.events.map(e => e.seq), audit.data.events.map((_, i) => i + 1));
    assert.equal(audit.data.events[0].prev_hash, '0'.repeat(64));
    // RC5: the hash binds the tenant and the event id.
    assert.equal(executed.hash, auditHash(executed, 'default'));
    assert.notEqual(auditHash(executed, 'acme'), executed.hash);
    assert.notEqual(auditHash({ ...executed, id: 'other-id' }, 'default'), executed.hash);
  } finally { await app.close(); }
});

test('tampering with an audit event breaks the chain', async () => {
  const app = await startApp();
  try {
    await runFlow(app);
    const events = await app.store.transaction(tx => tx.auditList('default', { after: 0, limit: 1000 }));
    assert.equal(verifyAuditChain(events, 'default').ok, true);

    const target = events.find(e => e.action === 'intent.executed');
    await app.store.transaction(async tx => {
      await tx.remove('default', 'audit_events', target.id);
      await tx.insert('default', 'audit_events', { ...target, detail: { state: 'VERIFIED', edited: true } });
    });
    let audit = await app.request('/v2/audit');
    assert.equal(audit.data.chain.ok, false);
    assert.match(audit.data.chain.reason, /hash mismatch/);

    // Removing an event leaves a sequence gap.
    await app.store.transaction(tx => tx.remove('default', 'audit_events', target.id));
    audit = await app.request('/v2/audit');
    assert.equal(audit.data.chain.ok, false);
    assert.match(audit.data.chain.reason, /sequence gap/);
  } finally { await app.close(); }
});

test('audit reads are paginated and audit events are tenant-scoped', async () => {
  const app = await startApp();
  try {
    await runFlow(app);
    const full = await app.request('/v2/audit');
    const total = full.data.events.length;
    assert.ok(total >= 3);
    const page1 = await app.request('/v2/audit?after=0&limit=2');
    assert.equal(page1.data.events.length, 2);
    assert.equal(page1.data.has_more, true);
    assert.equal(page1.data.chain.ok, true);
    assert.equal(page1.data.next_after, 2);
    const page2 = await app.request('/v2/audit?after=' + page1.data.next_after + '&limit=50');
    assert.equal(page2.data.events[0].seq, 3);
    assert.equal(page2.data.chain.ok, true);
    assert.equal(page1.data.events.length + page2.data.events.length, total);
    assert.equal(page2.data.head.seq, total);

    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['trust:read'] } });
    const acme = await app.request('/v2/audit', { key: minted.data.key });
    assert.deepEqual(acme.data.events, []);
    assert.equal(acme.data.head.seq, 0);
  } finally { await app.close(); }
});

test('signed checkpoints verify, and a truncated tail is detected against them', async () => {
  const app = await startApp();
  try {
    await runFlow(app);
    const checkpoint = await app.request('/v2/audit/checkpoint', { body: {} });
    assert.equal(checkpoint.status, 200);
    const signed = checkpoint.data;
    assert.equal(signed.protocol, 'contextodian/audit-checkpoint/v1');
    assert.equal(signed.payload.tenant_id, 'default');
    const publicJwk = app.keyring.activeSigner().publicKeyJwk;
    assert.equal(verifyCheckpoint(signed, publicJwk), true);
    assert.equal(verifyCheckpoint(signed, generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' })), false);
    assert.equal(verifyCheckpoint({ ...signed, payload: { ...signed.payload, seq: 1 } }, publicJwk), false);

    // A scoped key cannot create a checkpoint.
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'default', subject: 'reader', scopes: ['trust:read'] } });
    assert.equal((await app.request('/v2/audit/checkpoint', { key: minted.data.key, body: {} })).status, 403);

    const exported = (await app.request('/v2/audit/export')).data;
    assert.equal(exported.protocol, 'contextodian/audit-export/v1');
    assert.equal(exported.checkpoint.id, signed.id);
    assert.equal(exported.server_public_key.kty, 'OKP');
    const verified = verifyAuditExport(exported, exported.server_public_key);
    assert.equal(verified.ok, true, JSON.stringify(verified.checks));
    assert.equal(verified.checks.no_tail_deletion, true);

    // Tail deletion: drop the events at and after the checkpoint; the export no longer
    // reaches the checkpoint, and the checkpoint's seq/hash is no longer in the chain.
    const events = await app.store.transaction(tx => tx.auditList('default', { after: 0, limit: 1000 }));
    const checkpointSeq = Number(signed.payload.seq);
    for (const event of events.filter(e => e.seq >= checkpointSeq))
      await app.store.transaction(tx => tx.remove('default', 'audit_events', event.id));
    const truncated = (await app.request('/v2/audit/export')).data;
    const truncatedResult = verifyAuditExport(truncated, truncated.server_public_key);
    assert.equal(truncatedResult.checks.no_tail_deletion, false);
    assert.equal(truncatedResult.checks.checkpoint_in_export, false);
    assert.equal(truncatedResult.ok, false);

    // The CLI verifies a good export against the pinned server key fingerprint.
    const dir = mkdtempSync(join(tmpdir(), 'contextodian-audit-'));
    const file = join(dir, 'export.json');
    writeFileSync(file, JSON.stringify(exported));
    const pin = hash('signer-key', exported.server_public_key);
    const cli = await new Promise(resolve => execFile(process.execPath, [verifier, file, pin],
      (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr })));
    assert.equal(cli.code, 0, cli.stderr);
    assert.equal(JSON.parse(cli.stdout).ok, true);

    const wrongPin = await new Promise(resolve => execFile(process.execPath, [verifier, file, '0'.repeat(64)],
      (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr })));
    assert.notEqual(wrongPin.code, 0);
    assert.match(wrongPin.stderr, /pinned fingerprint/);
  } finally { await app.close(); }
});
