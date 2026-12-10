import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { engineerContext } from './services/context-engine.js';
import { registerTrustRoutes } from './routes/trust.js';
import { registerOllamaRoutes } from './routes/ollama.js';

dotenv.config({ path: process.env.CONTEXTODIAN_ENV_PATH || fileURLToPath(new URL('../../.env', import.meta.url)) });
const key = process.env.CONTEXTODIAN_API_KEY;
if (!key || key.length < 24 || key.startsWith('replace-')) throw Error('Set a strong CONTEXTODIAN_API_KEY (24+ characters)');
const dir = process.env.DATA_DIR || './data';
mkdirSync(dir, { recursive: true });
const statePath = join(dir, 'state.json');
let db = { sources: [], agents: [], runs: [], marketplace: [] };
try {
  db = { ...db, ...JSON.parse(readFileSync(statePath, 'utf8')) };
} catch (err) { if (err.code !== 'ENOENT') throw err; }
function save(state = db) {
  writeFileSync(statePath + '.tmp', JSON.stringify(state), { mode: 0o600 });
  renameSync(statePath + '.tmp', statePath);
}
function saveCollection(group, items) {
  save({ ...db, [group]: items });
  db[group] = items;
}
const app = express();
app.disable('x-powered-by');
app.use(cors({ origin: process.env.FRONTEND_URL || 'http://localhost:5173' }));
app.use(express.json({ limit: '2mb' }));
app.get('/health', (_req, res) => res.json({ status: 'ok', version: '1.2.0', trust_protocol: 'v2-experimental' }));
let minute = Date.now(), count = 0;
app.use(['/v1', '/v2'], (req, res, next) => {
  const supplied = Buffer.from(req.get('authorization') || '');
  const expected = Buffer.from('Bearer ' + key);
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected))
    return res.status(401).json({ error: 'Unauthorized' });
  if (Date.now() - minute > 60000) { minute = Date.now(); count = 0; }
  if (++count > 120) return res.status(429).json({ error: 'Rate limit exceeded' });
  next();
});
for (const group of ['sources', 'agents', 'marketplace']) {
  app.get('/v1/' + group, (_req, res) => res.json(db[group]));
  app.post('/v1/' + group, (req, res) => {
    const { name, text, model, run_id } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || name.length > 200)
      return res.status(400).json({ error: 'Valid name required' });
    let item = { id: randomUUID(), name: name.trim() };
    if (group === 'sources') {
      if (typeof text !== 'string' || !text.trim() || text.length > 500000)
        return res.status(400).json({ error: 'Valid source text required (max 500k characters)' });
      item.text = text;
    } else if (group === 'agents') {
      item.model = String(model || '').slice(0, 200);
      item.status = 'registered, not connected';
    } else {
      const run = db.runs.find(x => x.id === run_id);
      if (!run) return res.status(400).json({ error: 'Valid run_id required' });
      item.pack = run.pack;
    }
    saveCollection(group, [...db[group], item]);
    res.status(201).json(item);
  });
  app.delete('/v1/' + group + '/:id', (req, res) => {
    const items = db[group].filter(x => x.id !== req.params.id);
    if (items.length === db[group].length) return res.status(404).json({ error: 'Not found' });
    saveCollection(group, items);
    res.json({ ok: true });
  });
}
function createRun(body = {}) {
  const result = engineerContext({
    task: body.task,
    sources: body.sources ?? db.sources,
    maxTokens: body.max_tokens ?? 500
  });
  return { id: randomUUID(), created_at: new Date().toISOString(), ...result };
}
function safe(handler) {
  return (req, res, next) => { try { handler(req, res); } catch (err) { next(err); } };
}
app.post('/v1/context', safe((req, res) => {
  const item = createRun(req.body);
  saveCollection('runs', [...db.runs, item]);
  res.json(item);
}));
app.post('/v1/context/optimize', safe((req, res) => {
  const item = createRun(req.body);
  saveCollection('runs', [...db.runs, item]);
  res.json(item);
}));
app.post('/v1/factory/run', safe((req, res) => {
  const { tasks, ...rest } = req.body || {};
  if (!Array.isArray(tasks) || tasks.length < 1 || tasks.length > 50 ||
      tasks.some(t => typeof t !== 'string' || !t.trim()))
    return res.status(400).json({ error: 'Provide 1–50 nonempty tasks' });
  const results = tasks.map(task => createRun({ ...rest, task }));
  saveCollection('runs', [...db.runs, ...results]);
  res.json({ results });
}));
app.get('/v1/runs', (_req, res) => res.json(db.runs));
app.get('/v1/billing/usage', (_req, res) => res.json({
  runs: db.runs.length,
  estimated_input_tokens: db.runs.reduce((n, x) => n + x.before.tokens, 0),
  estimated_context_tokens: db.runs.reduce((n, x) => n + x.after.tokens, 0),
  billing: 'not configured'
}));
registerTrustRoutes(app, db, save);
registerOllamaRoutes(app, db);
app.use((err, _req, res, _next) => res.status(err.status || 400).json({ error: err.message }));
app.listen(Number(process.env.PORT || 4000), '0.0.0.0');
