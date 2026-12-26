import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import { engineerContext } from '../src/services/context-engine.js';

// RC8.1: reproducible real-model benchmark. 100 deterministic cases (5 original cases
// plus 95 generated from a fixed seed), two variants per case (full source text and the
// compressed context pack), identical prompt format, options and scoring as RC6:
// the answer must equal the expected number after trim(). Scoring is unchanged.
//
//   node backend/scripts/model-benchmark.mjs MODEL EXACT_OLLAMA_DIGEST
//   node backend/scripts/model-benchmark.mjs --dry-run      (lists the cases, no model)

const endpoint = 'http://127.0.0.1:11434';
const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');

// The five original RC6 cases, unchanged.
const originalCases = [
  { question: 'What is the retry timeout?', fact: 'The retry timeout is 17 seconds.', answer: '17' },
  { question: 'What is the cache expiration?', fact: 'The cache expiration is 43 minutes.', answer: '43' },
  { question: 'What is the retention period?', fact: 'The retention period is 29 days.', answer: '29' },
  { question: 'What is the worker concurrency?', fact: 'The worker concurrency is 13.', answer: '13' },
  { question: 'What is the maximum batch size?', fact: 'The maximum batch size is 71 records.', answer: '71' }
];

// Fixed-seed generator (mulberry32): same 95 extra cases on every run and machine.
function seeded(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const random = seeded(20261226);
const kinds = [
  { question: 'What is the retry timeout?', fact: n => `The retry timeout is ${n} seconds.` },
  { question: 'What is the cache expiration?', fact: n => `The cache expiration is ${n} minutes.` },
  { question: 'What is the retention period?', fact: n => `The retention period is ${n} days.` },
  { question: 'What is the worker concurrency?', fact: n => `The worker concurrency is ${n}.` },
  { question: 'What is the maximum batch size?', fact: n => `The maximum batch size is ${n} records.` }
];
const used = new Set(originalCases.map(c => c.fact));
const generated = [];
while (generated.length < 95) {
  const kind = kinds[generated.length % kinds.length];
  const n = 100 + Math.floor(random() * 900);
  const fact = kind.fact(n);
  if (used.has(fact)) continue;
  used.add(fact);
  generated.push({ question: kind.question, fact, answer: String(n) });
}
const cases = [...originalCases, ...generated];
const casesDigest = createHash('sha256').update(JSON.stringify(cases)).digest('hex');

if (dryRun) {
  console.log(JSON.stringify({ cases: cases.length, original: originalCases.length,
    generated: generated.length, cases_digest: casesDigest, first: cases[0], last: cases.at(-1) }, null, 2));
  process.exit(0);
}

const [model, expectedDigest] = args;
if (!model || !/^(sha256:)?[a-f0-9]{64}$/.test(expectedDigest ?? '')) {
  throw Error('Usage: model-benchmark.mjs MODEL EXACT_OLLAMA_DIGEST (or --dry-run)');
}
const tags = await (await fetch(endpoint + '/api/tags', { signal: AbortSignal.timeout(10000) })).json();
const selected = tags.models.find(m => m.name === model);
assert.equal(selected?.digest?.replace(/^sha256:/, ''), expectedDigest.replace(/^sha256:/, ''), 'Model digest mismatch');

const rows = [];
for (const { question, fact, answer } of cases) {
  const source = { id: 'runbook', text: Array(100).fill('The monitoring service logs a heartbeat on the backup network.').join('\n') + '\n' + fact };
  const result = engineerContext({ task: question, sources: [source], maxTokens: 200 });
  for (const [variant, context] of [['full', source.text], ['compressed', result.pack.context]]) {
    const start = performance.now();
    const response = await fetch(endpoint + '/api/generate', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model, prompt: context + '\n' + question + ' Answer only with the number.', stream: false,
        options: { temperature: 0, seed: 42, num_predict: 24, num_ctx: 4096 } }), signal: AbortSignal.timeout(180000) });
    assert.ok(response.ok, 'Ollama returned ' + response.status);
    const data = await response.json();
    assert.equal(data.done, true);
    assert.equal(typeof data.response, 'string');
    rows.push({ question, variant, expected: answer, actual: data.response.trim(), correct: data.response.trim() === answer,
      wall_ms: performance.now() - start, prompt_tokens: data.prompt_eval_count, output_tokens: data.eval_count,
      provider_total_ns: data.total_duration });
  }
}
console.log(JSON.stringify({ model, digest: selected.digest, node: process.version, platform: process.platform, arch: process.arch,
  seed: 42, cases: cases.length, cases_digest: casesDigest, rows,
  accuracy: Object.fromEntries(['full', 'compressed'].map(v => [v, rows.filter(r => r.variant === v && r.correct).length / cases.length])) }, null, 2));
