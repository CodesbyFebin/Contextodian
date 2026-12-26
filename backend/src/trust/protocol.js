import { createHash, createPublicKey, verify as verifySignature, randomUUID } from 'node:crypto';
import { engineerContext, countTokens } from '../services/context-engine.js';

function fail(message, status = 400) { const e = Error(message); e.status = status; throw e; }
export function canonical(value) {
  if (value === null || ['string','boolean','number'].includes(typeof value)) {
    if (typeof value === 'number' && !Number.isFinite(value)) throw Error('Non-finite number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype)
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  throw Error('Unsupported canonical data');
}
export const hash = (domain, value) => createHash('sha256')
  .update('contextodian/' + domain + '/v1\n' + canonical(value)).digest('hex');
export function merkleRoot(leaves) {
  if (!leaves.length) return hash('merkle-empty', []);
  let level = leaves.map((leaf, index) => hash('merkle-leaf', { index, leaf }));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(hash('merkle-node', { left: level[i], right: level[i + 1] ?? level[i] }));
    level = next;
  }
  return level[0];
}
export function verifyIntentSignature(intent, signature, jwk) {
  try {
    if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') return false;
    if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    return verifySignature(null, Buffer.from('contextodian/intent/v1\n' + canonical(intent)),
      createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signature, 'base64url'));
  } catch { return false; }
}
// RC1: server-signed receipts. The signed payload binds the receipt to the
// server key id, tenant, terminal state and the hash of the proof core.
export function proofCoreOf(proof) {
  return {intent_hash:proof?.intent_hash ?? null, pack_hash:proof?.pack_hash ?? null,
    merkle_root:proof?.merkle_root ?? null, source_hashes:proof?.source_hashes ?? null};
}
export function verifyAttestation(record, serverPublicJwk) {
  try {
    const attestation = record?.attestation;
    if (!attestation || attestation.protocol !== 'contextodian/receipt/v1' ||
        attestation.alg !== 'Ed25519' || !serverPublicJwk) return false;
    if (attestation.key_id !== hash('signer-key', serverPublicJwk)) return false;
    const payload = attestation.payload;
    if (!payload || payload.protocol !== 'contextodian/receipt/v1') return false;
    if (payload.key_id !== attestation.key_id || payload.intent_id !== record.id) return false;
    if (payload.state !== record.state) return false;
    if ((payload.tenant_id ?? null) !== (record.tenant_id ?? null)) return false;
    if (payload.proof_hash !== hash('proof', proofCoreOf(record.proof))) return false;
    if (typeof attestation.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(attestation.signature)) return false;
    return verifySignature(null, Buffer.from('contextodian/receipt/v1\n' + canonical(payload)),
      createPublicKey({ key: serverPublicJwk, format: 'jwk' }),
      Buffer.from(attestation.signature, 'base64url'));
  } catch { return false; }
}
// RC2: model executions are bound to the signed intent. The prompt is committed to
// by hash; the execution attestation covers model, prompt hash, output limit and output digest.
export const promptHash = prompt => createHash('sha256').update('contextodian/prompt/v1\n' + prompt).digest('hex');
export const outputDigest = answer => createHash('sha256').update('contextodian/output/v1\n' + answer).digest('hex');
export function checkExecutionBinding(intent, request) {
  const bound = intent?.execution;
  if (!bound) return 'Intent is not bound to a model execution';
  if (!request || typeof request !== 'object') return 'Execution parameters required';
  if (request.model !== bound.model) return 'Model does not match the signed execution intent';
  if (typeof request.prompt !== 'string' || promptHash(request.prompt) !== bound.prompt_hash)
    return 'Prompt does not match the signed execution intent';
  if (request.max_output_tokens !== bound.max_output_tokens)
    return 'max_output_tokens does not match the signed execution intent';
  return null;
}
export function verifyExecutionAttestation(record, serverPublicJwk) {
  try {
    const attestation = record?.execution_result?.attestation;
    if (!attestation || attestation.protocol !== 'contextodian/execution/v1' || attestation.alg !== 'Ed25519')
      return false;
    if (!serverPublicJwk || attestation.key_id !== hash('signer-key', serverPublicJwk)) return false;
    const payload = attestation.payload;
    const result = record.execution_result;
    if (!payload || payload.protocol !== 'contextodian/execution/v1') return false;
    if (payload.intent_id !== record.id || payload.model !== result.model ||
        payload.prompt_hash !== result.prompt_hash || payload.max_output_tokens !== result.max_output_tokens ||
        payload.output_digest !== result.output_digest || payload.tenant_id !== (record.tenant_id ?? null))
      return false;
    if (typeof attestation.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(attestation.signature)) return false;
    return verifySignature(null, Buffer.from('contextodian/execution/v1\n' + canonical(payload)),
      createPublicKey({ key: serverPublicJwk, format: 'jwk' }),
      Buffer.from(attestation.signature, 'base64url'));
  } catch { return false; }
}
const edges = { DESIRED:['SIGNED','DENIED'], SIGNED:['ADMITTED','DENIED'],
  ADMITTED:['EXECUTING','DENIED'], EXECUTING:['OBSERVED','UNVERIFIED'],
  OBSERVED:['VERIFIED','UNVERIFIED'], VERIFIED:[], UNVERIFIED:[], DENIED:[] };
export function advance(record, next) {
  if (!edges[record.state]?.includes(next)) fail('Invalid lifecycle transition',409);
  const previous = record.events.at(-1)?.hash ?? null;
  record.events.push({ state: next, previous, hash: hash('event', {
    index: record.events.length, state: next, previous, intent_id: record.id }) });
  record.state = next;
}
export function checkEventChain(record) {
  if (!record?.events?.length || record.events[0].state !== 'DESIRED') return false;
  let previous = null, state = null;
  for (const [index, event] of record.events.entries()) {
    if (index && !edges[state]?.includes(event.state)) return false;
    if (event.previous !== previous ||
        event.hash !== hash('event',{index,state:event.state,previous,intent_id:record.id})) return false;
    previous = event.hash; state = event.state;
  }
  return record.state === state;
}
export function createTrustEngine(db, options = {}) {
  db.trust_agents ??= []; db.intents ??= []; db.proofs ??= [];
  const maxBudget = options.maxTokens ?? 4000;
  // options.serverSigner (optional) attests executed receipts; options.serverPublicKey
  // verifies attestations, including those on records loaded from storage.
  const serverSigner = options.serverSigner ?? null;
  const serverPublicKey = options.serverPublicKey ?? serverSigner?.publicKeyJwk ?? null;
  function registerAgent({name,public_key} = {}) {
    if (typeof name !== 'string' || !name.trim() || name.length > 200) fail('Valid agent name required');
    try {
      if (!public_key || public_key.kty !== 'OKP' || public_key.crv !== 'Ed25519' ||
          typeof public_key.x !== 'string' || public_key.d !== undefined) throw Error();
      createPublicKey({key:public_key,format:'jwk'});
    } catch { fail('Valid public Ed25519 JWK required'); }
    const agent = {id:randomUUID(),name:name.trim(),public_key,created_at:new Date().toISOString()};
    db.trust_agents.push(agent); return agent;
  }
  function admit({intent,signature} = {}) {
    if (!intent || Array.isArray(intent) || typeof intent !== 'object') fail('Signed intent required');
    const {agent_id,task,source_ids,max_tokens,nonce,expires_at} = intent;
    const fields = Object.keys(intent).sort().join(',');
    if (fields !== 'agent_id,expires_at,max_tokens,nonce,source_ids,task' &&
        fields !== 'agent_id,execution,expires_at,max_tokens,nonce,source_ids,task')
      fail('Unexpected or missing intent fields');
    if (intent.execution !== undefined) {
      const bound = intent.execution;
      if (!bound || Array.isArray(bound) || typeof bound !== 'object' ||
          Object.keys(bound).sort().join(',') !== 'max_output_tokens,model,prompt_hash' ||
          typeof bound.model !== 'string' || !/^[a-zA-Z0-9_.:/-]{1,100}$/.test(bound.model) ||
          typeof bound.prompt_hash !== 'string' || !/^[0-9a-f]{64}$/.test(bound.prompt_hash) ||
          !Number.isInteger(bound.max_output_tokens) || bound.max_output_tokens < 1 || bound.max_output_tokens > 1024)
        fail('Invalid signed execution binding');
    }
    if (typeof agent_id !== 'string' || typeof task !== 'string' || !task.trim() || task.length > 10000 ||
        !Array.isArray(source_ids) || !source_ids.length || source_ids.length > 50 ||
        source_ids.some(x => typeof x !== 'string') || new Set(source_ids).size !== source_ids.length ||
        !Number.isInteger(max_tokens) || max_tokens < 1 || max_tokens > maxBudget ||
        typeof nonce !== 'string' || !/^[a-zA-Z0-9_-]{16,128}$/.test(nonce) ||
        typeof expires_at !== 'string' || !Number.isFinite(Date.parse(expires_at)))
      fail('Invalid signed intent fields');
    const expiry = Date.parse(expires_at), now = Date.now();
    if (expiry <= now || expiry > now + 300000) fail('Expired or overly long-lived intent',403);
    const agent = db.trust_agents.find(x => x.id === agent_id);
    if (!agent) fail('Unknown signer',403);
    if (!verifyIntentSignature(intent,signature,agent.public_key)) fail('Invalid Ed25519 signature',403);
    if (db.intents.some(x => x.intent.agent_id === agent_id && x.intent.nonce === nonce))
      fail('Replay detected',409);
    const sources = source_ids.map(id => db.sources.find(x => x.id === id));
    if (sources.some(x => !x)) fail('Unauthorized or missing context source',403);
    const snapshots = sources.map(x => ({id:x.id,text:x.text,digest:hash('source',{id:x.id,text:x.text})}));
    const record = {id:randomUUID(),tenant_id:options.tenantId ?? null,intent,signature,state:'DESIRED',
      snapshots,events:[],admitted_at:new Date().toISOString()};
    record.events.push({state:'DESIRED',previous:null,
      hash:hash('event',{index:0,state:'DESIRED',previous:null,intent_id:record.id})});
    advance(record,'SIGNED'); advance(record,'ADMITTED'); db.intents.push(record);
    return {id:record.id,state:record.state,intent_hash:hash('intent',intent),source_count:snapshots.length};
  }
  function verifyRecord(record) {
    if (!record?.result) return {ok:false,reason:'No execution observed'};
    const signer = db.trust_agents.find(x => x.id === record.intent.agent_id);
    const reconstructed = engineerContext({task:record.intent.task,
      sources:record.snapshots.map(x => ({id:x.id,text:x.text})),maxTokens:record.intent.max_tokens});
    const checks = {
      signature:!!signer && verifyIntentSignature(record.intent,record.signature,signer.public_key),
      event_chain:checkEventChain(record),
      source_snapshot:record.snapshots.every(s => s.digest === hash('source',{id:s.id,text:s.text})),
      merkle_root:merkleRoot(record.snapshots.map(x => x.digest)) === record.proof?.merkle_root,
      intent_hash:hash('intent',record.intent) === record.proof?.intent_hash,
      pack_hash:hash('pack',record.result.pack) === record.proof?.pack_hash,
      reproducible:canonical(reconstructed.pack) === canonical(record.result.pack) &&
        reconstructed.after.tokens === record.result.after.tokens &&
        reconstructed.before.tokens === record.result.before.tokens &&
        reconstructed.digest === record.result.digest &&
        record.result.after.tokens === countTokens(record.result.pack.context),
      nonempty:record.result.pack.key_facts.length > 0,
      state:['OBSERVED','VERIFIED','UNVERIFIED'].includes(record.state)
    };
    // RC1: a receipt stays verifiable after its sources are deleted or edited. Current
    // source state is reported as an observation, never as part of the receipt's validity.
    if (record.attestation || options.requireAttestation) {
      // RC2: historical receipts are verified with the key that signed them, looked up
      // by key_id in the server key registry (retired keys still verify; revoked do not).
      const key = options.serverKeyResolver
        ? options.serverKeyResolver(record.attestation?.key_id ?? null)
        : serverPublicKey;
      checks.server_attestation = verifyAttestation(record, key);
    }
    if (record.execution_result) {
      const execKey = options.serverKeyResolver
        ? options.serverKeyResolver(record.execution_result.attestation?.key_id ?? null)
        : serverPublicKey;
      checks.execution_attestation = verifyExecutionAttestation(record, execKey);
    }
    return {ok:Object.values(checks).every(Boolean),checks,
      signed_receipt:!!record.attestation,
      observations:{current_sources_match:record.snapshots.every(s => {
        const item=db.sources.find(x => x.id === s.id);
        return !!item && hash('source',{id:item.id,text:item.text}) === s.digest;
      })},
      scope:'Integrity and deterministic reproduction; factual accuracy and task success not evaluated'};
  }
  function execute({intent_id} = {}) {
    const record=db.intents.find(x => x.id === intent_id);
    if (!record) fail('Unknown intent',404);
    if (record.state !== 'ADMITTED') fail('Intent already used or not admitted',409);
    if (Date.parse(record.intent.expires_at) <= Date.now()) {
      advance(record,'DENIED'); fail('Admitted intent expired',403);
    }
    if (record.snapshots.some(s => {
      const x=db.sources.find(x => x.id === s.id);
      return !x || hash('source',{id:x.id,text:x.text}) !== s.digest;
    })) { advance(record,'DENIED'); fail('Source changed since admission',409); }
    advance(record,'EXECUTING');
    try {
      record.result=engineerContext({task:record.intent.task,
        sources:record.snapshots.map(x => ({id:x.id,text:x.text})),maxTokens:record.intent.max_tokens});
      record.proof={algorithm:'SHA-256',signed_receipt:false,intent_hash:hash('intent',record.intent),
        pack_hash:hash('pack',record.result.pack),
        merkle_root:merkleRoot(record.snapshots.map(x => x.digest)),
        source_hashes:record.snapshots.map(x => ({id:x.id,hash:x.digest}))};
      advance(record,'OBSERVED');
      advance(record,verifyRecord(record).ok?'VERIFIED':'UNVERIFIED');
      if (serverSigner) {
        record.attestation = serverSigner.attest(record);
        record.proof.signed_receipt = true;
      }
      db.proofs.push({id:record.id,proof:record.proof,result:record.result});
      return {intent_id:record.id,state:record.state,proof:record.proof,
        attestation:record.attestation ?? null,
        result:record.result,verification:verifyRecord(record),events:record.events};
    } catch(error) {
      if(record.state==='EXECUTING') advance(record,'UNVERIFIED');
      throw error;
    }
  }
  function verify(id) {
    const record=db.intents.find(x => x.id === id);
    if(!record) fail('Unknown intent',404);
    return {intent_id:record.id,state:record.state,verification:verifyRecord(record),
      proof:record.proof||null,attestation:record.attestation ?? null,
      execution:record.execution_result ?? null,execution_claim:record.execution_claim ?? null,
      events:record.events};
  }
  return {registerAgent,admit,execute,verify,
    listAgents:()=>db.trust_agents.map(({id,name,public_key,created_at})=>({id,name,public_key,created_at})),
    listProofs:()=>db.proofs.map(({id,proof})=>({id,proof}))};
}
