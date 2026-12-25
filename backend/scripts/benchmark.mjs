#!/usr/bin/env node
// ContextBench: reproducible micro-benchmarks for the context engine and the receipt path.
//
//   node scripts/benchmark.mjs [iterations]
//
// Prints one JSON object: node version, iterations, latency percentiles and throughput.
// It measures pure CPU work only (no network, no database): a baseline other machines
// can repeat, not a claim about production throughput.
import { performance } from 'node:perf_hooks';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { engineerContext, countTokens } from '../src/services/context-engine.js';
import { canonical, verifyIntentSignature } from '../src/trust/protocol.js';
import { countTokensForModel } from '../src/services/tokenizer.js';

const iterations = Number(process.argv[2] || 200);
const percentile = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))];

function bench(name, fn) {
  const samples = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    fn(i);
    samples.push(performance.now() - start);
  }
  samples.sort((a, b) => a - b);
  const total = samples.reduce((a, b) => a + b, 0);
  return { name, iterations, median_ms: Number(percentile(samples, 0.5).toFixed(3)),
    p95_ms: Number(percentile(samples, 0.95).toFixed(3)), ops_per_sec: Math.round(iterations / (total / 1000)) };
}

const lines = Array.from({ length: 400 }, (_, i) =>
  `Service ${i % 20} retries failed requests with exponential backoff and a jitter of ${i % 7} ms.`);
const source = { id: 'bench-source', text: lines.join('\n') };
const task = 'How should retries use exponential backoff?';

const pack = engineerContext({ task, sources: [source], maxTokens: 800 });
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const jwk = publicKey.export({ format: 'jwk' });
const intent = { agent_id: randomUUID(), task, source_ids: [source.id], max_tokens: 800,
  nonce: randomUUID(), expires_at: new Date(Date.now() + 60000).toISOString() };
const message = Buffer.from('contextodian/intent/v1\n' + canonical(intent));
const signature = sign(null, message, privateKey).toString('base64url');

const results = [
  bench('engineerContext (400 lines, 800 token budget)', () =>
    engineerContext({ task, sources: [source], maxTokens: 800 })),
  bench('intent signature verify (Ed25519)', () => verifyIntentSignature(intent, signature, jwk))
];

console.log(JSON.stringify({
  benchmark: 'contextodian-contextbench',
  node: process.version,
  platform: process.platform + '/' + process.arch,
  iterations,
  results,
  context_engine: { before_tokens: pack.before.tokens, after_tokens: pack.after.tokens,
    reduction_ratio: pack.ratio, token_method: pack.token_method,
    context_matches_count: pack.after.tokens === countTokens(pack.pack.context) },
  // RC6: the same context counted with a real BPE tokenizer and with the byte estimate.
  tokenizer: {
    sample: 'Retry failed requests with exponential backoff.',
    gpt4: countTokensForModel(pack.pack.context, 'gpt-4'),
    estimate: countTokensForModel(pack.pack.context, 'llama3.2:1b')
  }
}, null, 2));
