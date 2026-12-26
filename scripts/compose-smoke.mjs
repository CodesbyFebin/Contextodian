#!/usr/bin/env node
// Docker Compose smoke test for the RC3 stack.
//
//   node scripts/compose-smoke.mjs setup  /tmp/compose-state.json
//   docker compose restart api
//   node scripts/compose-smoke.mjs verify /tmp/compose-state.json
//
// setup drives the full signed-intent flow against the running stack. verify runs after
// the api container restarts: the source, the receipt and its server signature must
// survive the restart, and the executed intent must still refuse a second execution.
import { readFileSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { canonical } from '../backend/src/trust/protocol.js';

const [phase, stateFile] = process.argv.slice(2);
const base = process.env.CONTEXTODIAN_API_URL || 'http://127.0.0.1:4000';
const key = process.env.CONTEXTODIAN_API_KEY;
if (!['setup', 'verify'].includes(phase) || !stateFile || !key) {
  console.error('Usage: node scripts/compose-smoke.mjs setup|verify <state.json>');
  process.exit(2);
}

function assert(condition, message) { if (!condition) throw Error(message); }

async function api(path, body, method) {
  const response = await fetch(base + path, {
    method: method || (body ? 'POST' : 'GET'),
    headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + key },
    body: body ? JSON.stringify(body) : undefined
  });
  return { status: response.status, data: await response.json().catch(() => null) };
}

async function waitForApi() {
  for (let i = 0; i < 90; i++) {
    try { const health = await fetch(base + '/health'); if (health.ok) return; } catch {}
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw Error('API did not become healthy at ' + base);
}

async function setup() {
  await waitForApi();
  const health = (await api('/health')).data;
  assert(health.storage === 'postgres', 'expected the PostgreSQL store, got ' + health.storage);
  assert(health.signed_receipts === true, 'server-signed receipts are not enabled');

  const source = await api('/v1/sources', { name: 'compose smoke', text: Array(80).fill('Retry with backoff.').join('\n') });
  assert(source.status === 201, 'source create failed: ' + source.status);

  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const agent = await api('/v2/agents', { name: 'compose-smoke', public_key: publicKey.export({ format: 'jwk' }) });
  assert(agent.status === 200, 'agent register failed: ' + agent.status);

  const intent = { agent_id: agent.data.id, task: 'Retry with backoff', source_ids: [source.data.id],
    max_tokens: 250, nonce: randomUUID(), expires_at: new Date(Date.now() + 120000).toISOString() };
  const signature = sign(null, Buffer.from('contextodian/intent/v1\n' + canonical(intent)), privateKey).toString('base64url');
  const admitted = await api('/v2/intents', { intent, signature });
  assert(admitted.status === 200, 'intent admit failed: ' + admitted.status);
  const executed = await api('/v2/context', { intent_id: admitted.data.id });
  assert(executed.status === 200 && executed.data.state === 'VERIFIED', 'intent execute failed: ' + executed.status);

  const verified = await api('/v2/receipts/' + admitted.data.id + '/verify');
  assert(verified.data.verification.ok === true, 'receipt did not verify');
  assert(verified.data.verification.signed_receipt === true, 'receipt is not server-signed');

  writeFileSync(stateFile, JSON.stringify({ intent_id: admitted.data.id, source_id: source.data.id,
    agent_public_key: publicKey.export({ format: 'jwk' }), signed_by: executed.data.attestation.key_id }, null, 2));
  console.log(JSON.stringify({ phase: 'setup', ok: true, intent_id: admitted.data.id }));
}

async function verify() {
  await waitForApi();
  const state = JSON.parse(readFileSync(stateFile, 'utf8'));
  const sources = await api('/v1/sources');
  assert(sources.data.some(x => x.id === state.source_id), 'source did not survive the restart');
  const verified = await api('/v2/receipts/' + state.intent_id + '/verify');
  assert(verified.data.verification.ok === true, 'receipt no longer verifies after restart');
  assert(verified.data.verification.signed_receipt === true, 'receipt attestation lost after restart');
  assert(verified.data.attestation.key_id === state.signed_by, 'signing key changed across restart');
  const again = await api('/v2/context', { intent_id: state.intent_id });
  assert(again.status === 409, 'an executed intent was accepted again after restart: ' + again.status);
  console.log(JSON.stringify({ phase: 'verify', ok: true, intent_id: state.intent_id }));
}

try {
  if (phase === 'setup') await setup(); else await verify();
} catch (error) {
  console.error('compose smoke failed:', error.message);
  process.exit(1);
}
