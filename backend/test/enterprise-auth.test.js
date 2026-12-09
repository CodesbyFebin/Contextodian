import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {verifyIdentity} from '../src/enterprise/auth.js';
const secret='test-only-secret-with-at-least-32-bytes';
const claims={iss:'contextodian',aud:'contextodian-enterprise',sub:'alice',workspace_id:'tenant-a',exp:200};
function token(c=claims,key=secret,alg='HS256'){const h=Buffer.from(JSON.stringify({alg})).toString('base64url');const p=Buffer.from(JSON.stringify(c)).toString('base64url');return h+'.'+p+'.'+createHmac('sha256',key).update(h+'.'+p).digest('base64url');}
test('valid identity ignores client role',()=>assert.deepEqual(verifyIdentity(token({...claims,role:'owner'}),secret,100),{subject:'alice',workspace:'tenant-a'}));
test('reject forged signature',()=>assert.throws(()=>verifyIdentity(token(claims,'attacker'),secret,100)));
test('reject expired token',()=>assert.throws(()=>verifyIdentity(token(),secret,200)));
test('reject wrong audience',()=>assert.throws(()=>verifyIdentity(token({...claims,aud:'other'}),secret,100)));
test('reject algorithm substitution',()=>assert.throws(()=>verifyIdentity(token(claims,secret,'none'),secret,100)));
test('reject missing secret',()=>assert.throws(()=>verifyIdentity(token(),'',100)));
