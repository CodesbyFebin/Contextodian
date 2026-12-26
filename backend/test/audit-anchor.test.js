import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { auditHash, AUDIT_GENESIS, verifyAuditExport } from '../src/audit.js';
import { signerFromPrivateJwk } from '../src/trust/signing.js';

const signer = () => signerFromPrivateJwk(generateKeyPairSync('ed25519').privateKey.export({format:'jwk'}));
const tenant = 'tenant-a';
function event(seq, prev_hash, detail = null) {
  const e = {id: 'event-'+seq, version:2, seq, at:'2026-01-01T00:00:00Z', actor:'operator', action:'test', subject:null, detail, prev_hash};
  return {...e, hash:auditHash(e, tenant)};
}
function exported(events, key, seq = events.length) {
  const head = {seq:events.length, hash:events.at(-1)?.hash ?? AUDIT_GENESIS};
  return {protocol:'contextodian/audit-export/v1', tenant_id:tenant, from_seq:1, events, head,
    checkpoint:key.attestCheckpoint({tenant_id:tenant, seq, hash:events[seq-1]?.hash ?? AUDIT_GENESIS, at:'2026-01-01T00:00:00Z'})};
}
test('retained checkpoint prevents validly re-signed history and rollback, including key rotation', () => {
  const oldKey = signer(), newKey = signer();
  const a = event(1, AUDIT_GENESIS), b = event(2, a.hash), c = event(3,b.hash);
  const retained = {checkpoint:exported([a,b],oldKey).checkpoint, public_key:oldKey.publicKeyJwk, pin:oldKey.keyId};
  const check = e => verifyAuditExport(e, newKey.publicKeyJwk,{retained});
  assert.equal(check(exported([a,b,c],newKey)).ok,true);
  assert.equal(check(exported([a],newKey)).ok,false);
  const revised = event(2,a.hash,'rewritten');
  assert.equal(check(exported([a,revised,event(3,revised.hash)],newKey)).ok,false);
  assert.equal(check(exported([a,b,c],newKey,1)).ok,false);
  assert.equal(verifyAuditExport(exported([a,b,c],newKey),newKey.publicKeyJwk,{retained:{...retained,pin:'0'.repeat(64)}}).ok,false);
});
test('no partial page, false head, unknown version or unsigned genesis passes full verification', () => {
  const key = signer(), a = event(1,AUDIT_GENESIS), b = event(2,a.hash);
  const e = exported([a,b],key,1);
  const check = e => verifyAuditExport(e,key.publicKeyJwk).ok;
  assert.equal(check(e),true);
  assert.equal(check({...e,events:[a]}),false);
  assert.equal(check({...e,head:{seq:9,hash:b.hash}}),false);
  assert.equal(check({...e,from_seq:2,events:[b]}),false);
  assert.equal(check({...e,events:[a,{...b,version:3}]}),false);
  assert.equal(check(exported([],key)),true);
  assert.equal(check({...exported([],key),checkpoint:null}),false);
});
