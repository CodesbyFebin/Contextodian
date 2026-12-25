import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import { startApp, signedIntent } from './support/fixture.mjs';
import { promptHash } from '../src/trust/protocol.js';
import { finalizeExecution, markSending } from '../src/trust/execution.js';

const PROMPT = 'Summarize the retry advice.';
const GOOD = { model: 'llama3.2:1b', prompt: PROMPT, max_output_tokens: 64 };

async function startFakeOllama({ status = 200, hang = false } = {}) {
  const server = createServer((req, res) => {
    req.resume();
    if (hang) return; // never answer: simulates a timeout
    req.on('end', () => {
      if (status !== 200) { res.writeHead(status); res.end('upstream error'); return; }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: { content: 'Use exponential backoff.' }, done: true }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { url: 'http://127.0.0.1:' + server.address().port,
    close: () => new Promise(resolve => { server.closeAllConnections?.(); server.close(resolve); }) };
}

async function setup(app) {
  const source = await app.request('/v1/sources',
    { body: { name: 'doc', text: Array(80).fill('Retry with backoff.').join('\n') } });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = await app.request('/v2/agents',
    { body: { name: 'recovery', public_key: publicKey.export({ format: 'jwk' }) } });
  const execution = { model: GOOD.model, prompt_hash: promptHash(PROMPT), max_output_tokens: GOOD.max_output_tokens };
  const admitted = await app.request('/v2/intents', { body: signedIntent({
    agentId: agent.data.id, sourceIds: [source.data.id], privateKey, execution }) });
  assert.equal(admitted.status, 200);
  const executed = await app.request('/v2/context', { body: { intent_id: admitted.data.id } });
  assert.equal(executed.data.state, 'VERIFIED');
  return admitted.data.id;
}

const chat = (app, intentId) => app.request('/v2/models/ollama/chat', { body: { intent_id: intentId, ...GOOD } });

async function plantClaim(app, intentId, patch) {
  await app.store.transaction(async tx => {
    const record = await tx.getIntent('default', intentId);
    record.execution_claim = { token: 'stale-token', phase: 'claimed',
      claimed_at: new Date().toISOString(), lease_expires_at: Date.now() - 1000,
      model: GOOD.model, prompt_hash: promptHash(PROMPT), max_output_tokens: 64, attempt: 1, ...patch };
    await tx.saveIntent('default', record);
  });
}

const getRecord = (app, intentId) => app.store.transaction(tx => tx.getIntent('default', intentId));

test('crash before sending: an expired claim is recovered and the intent still runs', async () => {
  const ollama = await startFakeOllama();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    await plantClaim(app, intentId, { phase: 'claimed' });
    const response = await chat(app, intentId);
    assert.equal(response.status, 200);
    const record = await getRecord(app, intentId);
    assert.equal(record.execution_result.model, GOOD.model);
    assert.equal(record.execution_claim, undefined);
    assert.equal(record.execution_recoveries.length, 1);
    assert.equal(record.execution_recoveries[0].previous_token, 'stale-token');
  } finally { await app.close(); await ollama.close(); }
});

test('crash while sending: the expired claim becomes ambiguous and blocks retries', async () => {
  const ollama = await startFakeOllama();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    await plantClaim(app, intentId, { phase: 'sending' });
    const blocked = await chat(app, intentId);
    assert.equal(blocked.status, 409);
    assert.match(blocked.data.error, /ambiguous/i);
    const record = await getRecord(app, intentId);
    assert.equal(record.execution_claim.phase, 'ambiguous');
    assert.equal(record.execution_result, undefined);
    // A second attempt is still refused: no automatic duplicate execution.
    assert.equal((await chat(app, intentId)).status, 409);
  } finally { await app.close(); await ollama.close(); }
});

test('upstream 5xx is ambiguous: blocked until an operator reconciles it', async () => {
  const ollama = await startFakeOllama({ status: 500 });
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    const failed = await chat(app, intentId);
    assert.equal(failed.status, 409);
    assert.match(failed.data.error, /ambiguous/i);
    let record = await getRecord(app, intentId);
    assert.equal(record.execution_claim.phase, 'ambiguous');
    assert.equal((await chat(app, intentId)).status, 409);

    // Reconciliation with an outcome other than "failed" is refused.
    const wrong = await app.request('/v2/receipts/' + intentId + '/executions/reconcile',
      { body: { outcome: 'completed', evidence: 'provider log 123' } });
    assert.equal(wrong.status, 400);

    // RC4: reconciliation needs its dedicated scope - a trust:execute key is not enough.
    const minted = await app.request('/v1/api-keys', { body: { tenant: 'acme', subject: 'bot',
      scopes: ['trust:read', 'trust:execute'] } });
    assert.equal((await app.request('/v2/receipts/' + intentId + '/executions/reconcile',
      { key: minted.data.key, body: { outcome: 'failed', evidence: 'provider log 123' } })).status, 403);

    // RC4: reconciliation without evidence is refused.
    const noEvidence = await app.request('/v2/receipts/' + intentId + '/executions/reconcile',
      { body: { outcome: 'failed' } });
    assert.equal(noEvidence.status, 400);

    const reconciled = await app.request('/v2/receipts/' + intentId + '/executions/reconcile',
      { body: { outcome: 'failed', evidence: 'provider log 123', note: 'provider logs show no completion' } });
    assert.equal(reconciled.status, 200);
    assert.equal(reconciled.data.retry_allowed, true);
    record = await getRecord(app, intentId);
    assert.equal(record.execution_claim, undefined);
    assert.equal(record.execution_reconciliations.length, 1);
    assert.equal(record.execution_reconciliations[0].by, 'workspace-admin');
    assert.equal(record.execution_reconciliations[0].evidence, 'provider log 123');
  } finally { await app.close(); await ollama.close(); }
});

test('a timeout is ambiguous, not a retryable failure', async () => {
  const ollama = await startFakeOllama({ hang: true });
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url, executionTimeoutMs: 150 } });
  try {
    const intentId = await setup(app);
    const response = await chat(app, intentId);
    assert.equal(response.status, 409);
    assert.match(response.data.error, /ambiguous/i);
    const record = await getRecord(app, intentId);
    assert.equal(record.execution_claim.phase, 'ambiguous');
  } finally { await app.close(); await ollama.close(); }
});

test('a connection refused is definite: the claim is released and the intent can run once the provider is up', async () => {
  const closed = await startFakeOllama();
  const deadUrl = closed.url;
  await closed.close();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: deadUrl } });
  const ollama = await startFakeOllama();
  try {
    const intentId = await setup(app);
    const refused = await chat(app, intentId);
    assert.equal(refused.status, 502);
    let record = await getRecord(app, intentId);
    assert.equal(record.execution_claim, undefined, 'claim released after a definite pre-send failure');
    assert.equal(record.execution_result, undefined);
  } finally { await app.close(); await ollama.close(); }
});

test('a stale worker holding a superseded token cannot write the execution', async () => {
  const ollama = await startFakeOllama();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    await plantClaim(app, intentId, { phase: 'claimed', lease_expires_at: Date.now() + 60000, token: 'worker-A' });
    // Worker A is marked sending, then stalls past its lease.
    assert.equal(await markSending({ store: app.store, tenant: 'default', intentId, token: 'worker-A', leaseMs: -1 }), true);
    // Worker B recovers the claim? No: a 'sending' claim is ambiguous, so nothing may take it over.
    const blocked = await chat(app, intentId);
    assert.equal(blocked.status, 409);
    // Worker A now wakes up and tries to finalize with its old token.
    const stale = await finalizeExecution({ store: app.store, keyring: app.keyring, tenant: 'default',
      intentId, token: 'worker-A', request: GOOD, answer: 'late answer', done: true });
    assert.equal(stale.error.status, 409);
    const record = await getRecord(app, intentId);
    assert.equal(record.execution_result, undefined, 'a superseded token writes nothing');
    assert.equal(record.execution_claim.phase, 'ambiguous');
  } finally { await app.close(); await ollama.close(); }
});

test('a live claim held by another worker is refused without blocking it', async () => {
  const ollama = await startFakeOllama();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    await plantClaim(app, intentId, { phase: 'claimed', lease_expires_at: Date.now() + 60000, token: 'live-worker' });
    const response = await chat(app, intentId);
    assert.equal(response.status, 409);
    assert.match(response.data.error, /already claimed/);
    const record = await getRecord(app, intentId);
    assert.equal(record.execution_claim.token, 'live-worker');
    assert.equal(record.execution_claim.phase, 'claimed');
  } finally { await app.close(); await ollama.close(); }
});


test('a live claim cannot be reconciled: only an ambiguous outcome can', async () => {
  const ollama = await startFakeOllama();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    // phase 'claimed', lease live: a worker may be about to dispatch.
    await plantClaim(app, intentId, { phase: 'claimed', lease_expires_at: Date.now() + 60000, token: 'worker-A' });
    const reconcile = body => app.request('/v2/receipts/' + intentId + '/executions/reconcile', { body });
    const live = await reconcile({ outcome: 'failed', evidence: 'operator says so' });
    assert.equal(live.status, 409);
    assert.match(live.data.error, /ambiguous/i);
    assert.equal((await getRecord(app, intentId)).execution_claim.token, 'worker-A', 'the live claim is untouched');

    // phase 'sending', lease live: the provider may be executing right now.
    await plantClaim(app, intentId, { phase: 'sending', lease_expires_at: Date.now() + 60000, token: 'worker-B' });
    const inFlight = await reconcile({ outcome: 'failed', evidence: 'operator says so' });
    assert.equal(inFlight.status, 409);
    assert.equal((await getRecord(app, intentId)).execution_claim.phase, 'sending');
  } finally { await app.close(); await ollama.close(); }
});

test('markSending and finalizeExecution enforce phase, lease and token', async () => {
  const ollama = await startFakeOllama();
  const app = await startApp({ config: { enableOllama: true, ollamaUrl: ollama.url } });
  try {
    const intentId = await setup(app);
    await plantClaim(app, intentId, { phase: 'claimed', lease_expires_at: Date.now() - 1, token: 'expired' });
    // An expired lease is not dispatched.
    assert.equal(await markSending({ store: app.store, tenant: 'default', intentId, token: 'expired' }), false);

    await plantClaim(app, intentId, { phase: 'claimed', lease_expires_at: Date.now() + 60000, token: 'live' });
    // A wrong token is not dispatched.
    assert.equal(await markSending({ store: app.store, tenant: 'default', intentId, token: 'other' }), false);
    // The right token, in phase 'claimed', with a live lease, is dispatched once.
    assert.equal(await markSending({ store: app.store, tenant: 'default', intentId, token: 'live' }), true);
    // Already sending: a second dispatch is refused.
    assert.equal(await markSending({ store: app.store, tenant: 'default', intentId, token: 'live' }), false);

    // Finalization requires the sending phase and the same token.
    const wrongToken = await finalizeExecution({ store: app.store, keyring: app.keyring, tenant: 'default',
      intentId, token: 'other', request: GOOD, answer: 'x', done: true });
    assert.equal(wrongToken.error.status, 409);
    const ok = await finalizeExecution({ store: app.store, keyring: app.keyring, tenant: 'default',
      intentId, token: 'live', request: GOOD, answer: 'Use exponential backoff.', done: true });
    assert.ok(ok.execution);
  } finally { await app.close(); await ollama.close(); }
});
