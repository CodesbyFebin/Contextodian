import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, randomUUID } from 'node:crypto';
import { canonical, checkEventChain, createTrustEngine, merkleRoot } from '../src/trust/protocol.js';

function fixture() {
  const db={sources:[{id:'doc1',text:Array(100).fill('Retry failed requests with backoff.').join('\n')}],
    trust_agents:[],intents:[],proofs:[]};
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const trust=createTrustEngine(db);
  const agent=trust.registerAgent({name:'test',public_key:publicKey.export({format:'jwk'})});
  const intent={agent_id:agent.id,task:'Retry requests',source_ids:['doc1'],
    max_tokens:250,nonce:randomUUID(),expires_at:new Date(Date.now()+60000).toISOString()};
  const signature=sign(null,Buffer.from('contextodian/intent/v1\n'+canonical(intent)),privateKey).toString('base64url');
  return {db,trust,intent,signature};
}
test('Ed25519 intent admits and yields independently rechecked receipt',()=>{
  const f=fixture(),adm=f.trust.admit({intent:f.intent,signature:f.signature});
  assert.equal(adm.state,'ADMITTED');
  const x=f.trust.execute({intent_id:adm.id});
  assert.equal(x.state,'VERIFIED');assert.equal(x.verification.ok,true);
  assert.equal(f.trust.verify(adm.id).verification.ok,true);
  assert.equal(checkEventChain(f.db.intents[0]),true);
});
test('bad signature rejects admission',()=>{
  const f=fixture();
  assert.throws(()=>f.trust.admit({intent:f.intent,signature:'invalid'}),/Invalid Ed25519/);
  assert.equal(f.db.intents.length,0);
});
test('replay nonce is rejected',()=>{
  const f=fixture();f.trust.admit({intent:f.intent,signature:f.signature});
  assert.throws(()=>f.trust.admit({intent:f.intent,signature:f.signature}),/Replay detected/);
});
test('expired intent fails closed',()=>{
  const f=fixture();f.intent.expires_at=new Date(Date.now()-1000).toISOString();
  assert.throws(()=>f.trust.admit({intent:f.intent,signature:f.signature}),/Expired/);
});
test('source changes after admission deny execution',()=>{
  const f=fixture(),adm=f.trust.admit({intent:f.intent,signature:f.signature});
  f.db.sources[0].text='Tampered';
  assert.throws(()=>f.trust.execute({intent_id:adm.id}),/Source changed/);
  assert.equal(f.db.intents[0].state,'DENIED');
});
test('tampered context digest is detected',()=>{
  const f=fixture(),adm=f.trust.admit({intent:f.intent,signature:f.signature});
  f.trust.execute({intent_id:adm.id});f.db.intents[0].result.pack.context='forged';
  assert.equal(f.trust.verify(adm.id).verification.ok,false);
});
test('tampered state history cannot verify',()=>{
  const f=fixture(),adm=f.trust.admit({intent:f.intent,signature:f.signature});
  f.trust.execute({intent_id:adm.id});f.db.intents[0].events[3].state='VERIFIED';
  assert.equal(f.trust.verify(adm.id).verification.checks.event_chain,false);
});
test('Merkle hash binds source order',()=>{
  assert.equal(merkleRoot(['a','b']),merkleRoot(['a','b']));
  assert.notEqual(merkleRoot(['a','b']),merkleRoot(['b','a']));
});
test('admitted execution is one-time',()=>{
  const f=fixture(),adm=f.trust.admit({intent:f.intent,signature:f.signature});
  f.trust.execute({intent_id:adm.id});
  assert.throws(()=>f.trust.execute({intent_id:adm.id}),/already used/);
});
test('missing relevant context is UNVERIFIED',()=>{
  const f=fixture();f.db.sources[0].text='Irrelevant information about gardening.';
  const adm=f.trust.admit({intent:f.intent,signature:f.signature});
  assert.equal(f.trust.execute({intent_id:adm.id}).state,'UNVERIFIED');
});
