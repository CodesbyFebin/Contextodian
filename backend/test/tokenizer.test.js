import test from 'node:test';
import assert from 'node:assert/strict';
import { startApp } from './support/fixture.mjs';
import { countTokensForModel, countTokensForModelDetailed, encodingForModel } from '../src/services/tokenizer.js';

test('tokenizer: known models use the exact tiktoken encoding', () => {
  assert.equal(encodingForModel('gpt-4'), 'cl100k_base');
  assert.equal(encodingForModel('gpt-4o'), 'o200k_base');
  const hello = countTokensForModel('hello world', 'gpt-4');
  assert.equal(hello.exact, true);
  assert.equal(hello.method, 'tiktoken:cl100k_base');
  assert.equal(hello.tokens, 2);
  // A repeated sentence is tokenized per occurrence, not estimated from bytes.
  const text = Array(20).fill('Retry failed requests with exponential backoff.').join('\n');
  const exact = countTokensForModel(text, 'gpt-4');
  assert.equal(exact.exact, true);
  assert.ok(exact.tokens > 20);
  assert.notEqual(exact.tokens, Math.ceil(Buffer.byteLength(text, 'utf8') / 4));
});

test('tokenizer: unknown models fall back to the byte estimate and say so', () => {
  const text = 'Retry failed requests with exponential backoff.';
  const unknown = countTokensForModel(text, 'llama3.2:1b');
  assert.equal(unknown.exact, false);
  assert.equal(unknown.method, 'utf8-bytes/4-estimate');
  assert.equal(unknown.tokens, Math.ceil(Buffer.byteLength(text, 'utf8') / 4));
  const none = countTokensForModel(text);
  assert.equal(none.exact, false);
  const detailed = countTokensForModelDetailed(text, 'gpt-4');
  assert.equal(typeof detailed.estimate, 'number');
  assert.equal(detailed.difference, detailed.tokens - detailed.estimate);
});

test('token counting route reports the method and respects scope', async () => {
  const app = await startApp();
  try {
    const counted = await app.request('/v1/tokens/count', { body: { text: 'hello world', model: 'gpt-4' } });
    assert.equal(counted.status, 200);
    assert.equal(counted.data.text_tokens.tokens, 2);
    assert.equal(counted.data.text_tokens.exact, true);
    const estimate = await app.request('/v1/tokens/count', { body: { text: 'hello world', model: 'llama3.2:1b' } });
    assert.equal(estimate.data.text_tokens.exact, false);
    const minted = await app.request('/v1/api-keys',
      { body: { tenant: 'acme', subject: 'bot', scopes: ['sources:read'] } });
    assert.equal((await app.request('/v1/tokens/count', { key: minted.data.key,
      body: { text: 'hello' } })).status, 403);
  } finally { await app.close(); }
});
