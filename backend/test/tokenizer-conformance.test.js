import test from 'node:test';
import assert from 'node:assert/strict';
import { countTokensForModel, countTokensForModelDetailed } from '../src/services/tokenizer.js';
import { modelTokenCount, optimizeModelContext } from '../src/services/model-context.js';

// RC8: tokenizer conformance. The expected numbers are fixed from the pinned js-tiktoken
// encodings (cl100k_base for gpt-4 / gpt-3.5-turbo, o200k_base for gpt-4o). If a library
// or mapping change alters a count, this test fails.
const REFERENCE = [
  ['hello world', 2],
  ['Retry failed requests with exponential backoff.', 8],
  ['The quick brown fox jumps over the lazy dog.', 10],
  ['{"source":"doc-1","text":"Retry with backoff."}', 15]
];

test('exact token counts match the pinned tiktoken encodings', () => {
  for (const [text, expected] of REFERENCE) {
    for (const model of ['gpt-4', 'gpt-3.5-turbo', 'gpt-4o', 'gpt-4o-mini']) {
      const counted = countTokensForModel(text, model);
      assert.equal(counted.exact, true, model);
      assert.equal(counted.tokens, expected, model + ': ' + text);
      assert.match(counted.method, /^tiktoken:(cl100k_base|o200k_base)$/);
    }
    // The tokenizer and the model-context selector agree for every supported model.
    for (const model of ['gpt-4', 'gpt-4o', 'gpt-3.5-turbo', 'gpt-4o-mini'])
      assert.equal(modelTokenCount(model, text), expected, 'model-context ' + model);
  }
});

test('unsupported models fail closed in the model-context selector and estimate in the tokenizer', () => {
  assert.throws(() => modelTokenCount('llama3.2:1b', 'hello world'), /Unsupported tokenizer model/);
  const estimated = countTokensForModel('hello world', 'llama3.2:1b');
  assert.equal(estimated.exact, false);
  assert.equal(estimated.method, 'utf8-bytes/4-estimate');
  assert.equal(countTokensForModel('hello world', '').exact, false);
  assert.equal(countTokensForModel('', 'gpt-4').tokens, 0);
});

test('token counts never exceed the byte estimate by more than the text itself', () => {
  const text = Array(30).fill('Retry failed requests with exponential backoff.').join('\n');
  const detailed = countTokensForModelDetailed(text, 'gpt-4');
  assert.equal(detailed.exact, true);
  assert.equal(detailed.difference, detailed.tokens - detailed.estimate);
  assert.ok(detailed.tokens > 0 && detailed.tokens < Buffer.byteLength(text, 'utf8'));
});

test('model-context optimization stays inside the model-token budget and reports coverage', () => {
  const sources = [{ id: 's1', text: Array(60).fill('Retry failed requests with exponential backoff.').join('\n') }];
  const result = optimizeModelContext({ task: 'How should retries use exponential backoff?',
    sources, maxTokens: 120, model: 'gpt-4' });
  assert.equal(result.token_method, 'js-tiktoken@1.0.21:gpt-4');
  assert.ok(modelTokenCount('gpt-4', result.pack.context) <= 120);
  assert.equal(result.after.tokens, modelTokenCount('gpt-4', result.pack.context));
  assert.ok(result.coverage >= 0 && result.coverage <= 1);
  assert.equal(result.checks.token_cap, true);
  assert.equal(result.certified, false);
  for (const fact of result.pack.key_facts) assert.equal(fact.text, fact.text.trim());
  assert.throws(() => optimizeModelContext({ task: 'x', sources, maxTokens: 10, model: 'llama3.2:1b' }),
    /Unsupported tokenizer model/);
});
