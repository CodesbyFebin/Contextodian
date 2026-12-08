import { createHash } from 'node:crypto';
const words = s => String(s).toLowerCase().match(/[\p{L}\p{N}_]+/gu) || [];
export const countTokens = s => Math.ceil(Buffer.byteLength(String(s), 'utf8') / 4);
export function scoreRelevance(text, task) {
  const query = new Set(words(task));
  const found = new Set(words(text));
  return query.size ? Math.round(100 * [...query].filter(x => found.has(x)).length / query.size) : 0;
}
export function engineerContext({ task, sources = [], maxTokens = 500 }) {
  if (typeof task !== 'string' || !task.trim() || !Array.isArray(sources) ||
      !Number.isInteger(maxTokens) || maxTokens < 1 || maxTokens > 32000) {
    throw new Error('Invalid task, sources, or token budget');
  }
  if (sources.length > 200 || sources.some(x => !x || typeof x !== 'object' ||
      typeof (x.text ?? x.content ?? '') !== 'string')) {
    throw new Error('Invalid source list');
  }
  const redact = s => s
    .replace(/[\w.+-]+@[\w.-]+\.[a-z]{2,}/gi, '[EMAIL]')
    .replace(/\b(?:sk|ghp)_[\w-]{12,}\b/g, '[SECRET]');
  const raw = sources.map(s => String(s.text ?? s.content ?? ''));
  const before = countTokens(raw.join('\n'));
  const candidates = sources.flatMap((s, i) => redact(raw[i])
    .split(/\n+|(?<=[.!?])\s+/)
    .map(text => ({
      source: String(s.id ?? s.file ?? i),
      text: text.trim(),
      relevance: scoreRelevance(text, task)
    })))
    .filter(x => x.text && x.relevance > 0)
    .sort((a, b) => b.relevance - a.relevance);
  const seen = new Set();
  const facts = [];
  const budget = Math.min(maxTokens, Math.max(1, Math.floor(before / 10)));
  const serialize = xs => xs.length ? JSON.stringify(xs) : '';
  for (const candidate of candidates) {
    const key = candidate.text.toLowerCase().replace(/\s+/g, ' ').trim();
    if (seen.has(key)) continue;
    seen.add(key);
    if (countTokens(serialize([...facts, candidate])) <= budget) facts.push(candidate);
  }
  const context = serialize(facts);
  const after = countTokens(context);
  return {
    pack: { goal: task, key_facts: facts, context },
    before: { tokens: before }, after: { tokens: after },
    ratio: before ? '100:' + (100 * after / before).toFixed(1) : null,
    token_method: 'UTF-8 bytes / 4 estimate',
    checks: {
      token_cap: after <= maxTokens,
      no_duplicates: true,
      source_references: facts.every(x => Boolean(x.source)),
      contradictions: 'not evaluated',
      pii: 'limited pattern redaction',
      task_success: 'not evaluated'
    },
    coverage: candidates.length ? facts.length / candidates.length : 0,
    certified: false,
    digest: createHash('sha256').update(context).digest('hex'),
    warnings: facts.length ? [] : ['No matching excerpt fits the budget; provide more relevant sources or increase your budget.']
  };
}
export const optimizeTo100 = result => result;
