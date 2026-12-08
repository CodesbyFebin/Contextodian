#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { createTrustEngine,hash } from '../backend/src/trust/protocol.js';

const filename=process.argv[2];
const pin=process.argv[3];
if(!filename || !/^[a-f0-9]{64}$/.test(pin||'')){
  console.error('Usage: node cli/verify-receipt.mjs export.json TRUSTED_ED25519_PUBLIC_KEY_SHA256_FINGERPRINT');
  process.exit(2);
}
try{
  const exported=JSON.parse(readFileSync(filename,'utf8'));
  if(exported.protocol!=='contextodian/proof-export/v1')throw Error('Unsupported export');
  const public_key=exported.signer_public_key;
  const fingerprint=hash('signer-key',public_key);
  if(fingerprint!==pin)throw Error('Signer public key does not match the independently pinned fingerprint');
  const record=exported.record;
  const db={sources:record.snapshots.map(x=>({id:x.id,text:x.text})),
    trust_agents:[{id:record.intent.agent_id,public_key}],intents:[record],proofs:[]};
  const validation=createTrustEngine(db).verify(record.id);
  console.log(JSON.stringify({fingerprint,offline_snapshot_only:true,
    result:validation.verification},null,2));
  if(!validation.verification.ok)process.exitCode=1;
}catch(error){console.error('Proof verification failed:',error.message);process.exitCode=1;}
