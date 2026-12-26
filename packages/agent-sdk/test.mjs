import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createContextodianClient,signIntent,signerFingerprint,executionBinding } from './index.mjs';
import { verifyIntentSignature, checkExecutionBinding, promptHash } from '../../backend/src/trust/protocol.js';
test('SDK signs a verifiable Ed25519 intent',()=>{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const jwk=publicKey.export({format:'jwk'});
  const intent={agent_id:'signed',task:'test',source_ids:['doc'],max_tokens:20,
    nonce:'abc-abc-abc-abc-1234',expires_at:'2099-01-01T00:00:00.000Z'};
  assert.equal(verifyIntentSignature(intent,signIntent(intent,privateKey),jwk),true);
  assert.match(signerFingerprint(jwk),/^[0-9a-f]{64}$/);
});
test('SDK refuses insecure remote HTTP',()=>{
  assert.throws(()=>createContextodianClient({apiUrl:'http://example.com:4000',
    apiKey:'a'.repeat(30)}),/HTTPS/);
});
test('SDK registration only sends public key',async()=>{
  const {privateKey}=generateKeyPairSync('ed25519');
  let body;
  const client=createContextodianClient({apiKey:'a'.repeat(30),
    fetchImpl:async(url,opts)=>{
      assert.ok(url.startsWith('http://127.0.0.1:4000'));
      body=JSON.parse(opts.body);
      return {ok:true,json:async()=>({id:'registered',...body})};
    }});
  const agent=await client.registerSigner('test',privateKey);
  assert.equal(agent.id,'registered');
  assert.equal(body.public_key.d,undefined);
  assert.equal(body.public_key.kty,'OKP');
});

test('SDK binds a model execution into the signed intent',()=>{
  const binding=executionBinding({model:'llama3.2:1b',prompt:'Summarize the retry advice.',max_output_tokens:64});
  assert.equal(binding.prompt_hash,promptHash('Summarize the retry advice.'));
  assert.equal(checkExecutionBinding({execution:binding},{model:'llama3.2:1b',
    prompt:'Summarize the retry advice.',max_output_tokens:64}),null);
  assert.match(checkExecutionBinding({execution:binding},{model:'other:1b',
    prompt:'Summarize the retry advice.',max_output_tokens:64}),/Model does not match/);
});
test('SDK admitSigned sends the execution binding inside the signed intent',async()=>{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const jwk=publicKey.export({format:'jwk'});
  let body;
  const client=createContextodianClient({apiKey:'a'.repeat(30),
    fetchImpl:async(url,opts)=>{body=JSON.parse(opts.body);return {ok:true,json:async()=>({id:'admitted'})};}});
  const execution=executionBinding({model:'llama3.2:1b',prompt:'hello',max_output_tokens:32});
  await client.admitSigned({agent_id:'signed',task:'t',source_ids:['doc'],privateKey,execution});
  assert.deepEqual(body.intent.execution,execution);
  assert.equal(verifyIntentSignature(body.intent,body.signature,jwk),true);
});
