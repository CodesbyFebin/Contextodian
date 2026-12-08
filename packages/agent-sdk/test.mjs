import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createContextodianClient,signIntent,signerFingerprint } from './index.mjs';
import { verifyIntentSignature } from '../../backend/src/trust/protocol.js';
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
