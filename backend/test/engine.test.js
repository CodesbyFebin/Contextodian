import test from 'node:test';
import assert from 'node:assert/strict';
import { engineerContext, countTokens } from '../src/services/context-engine.js';
test('empty sources do not invent tokens', () => {
  const result = engineerContext({ task: 'Fix login', sources: [], maxTokens: 500 });
  assert.equal(result.before.tokens, 0);
  assert.equal(result.after.tokens, 0);
  assert.equal(result.certified, false);
});
test('budget and serialized context must match', () => {
  const result = engineerContext({
    task: 'fix login authentication',
    sources: [{ id: 'auth.ts', text: Array(30).fill('Fix login authentication using refreshed tokens.').join('\n') }],
    maxTokens: 250
  });
  assert.ok(result.after.tokens <= 250);
  assert.equal(result.after.tokens, countTokens(result.pack.context));
  assert.equal(result.pack.key_facts.length, 1);
});
test('reject invalid budgets', () => {
  assert.throws(() => engineerContext({ task: 'Fix login', maxTokens: -1 }), /Invalid/);
});
test('invalid source shapes are rejected', () => {
  assert.throws(() => engineerContext({ task: 'Fix login', sources: [null] }), /Invalid source/);
});
test('source and digest are deterministic', () => {
  const input = { task: 'Find retry', sources: [{ id: 'docs', text: Array(50).fill('Retry failed requests safely.').join('\n') }], maxTokens: 200 };
  const a = engineerContext(input), b = engineerContext(input);
  assert.equal(a.digest, b.digest);
  assert.ok(a.pack.key_facts.every(f => f.source === 'docs'));
});
