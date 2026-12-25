import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { signerFromPrivateJwk } from '../src/trust/signing.js';
import { canonical } from '../src/trust/protocol.js';
const cli = fileURLToPath(new URL('../../cli/timestamp-audit.mjs',import.meta.url));
test('real OpenSSL RFC3161 response verifies with independent TSA certificate and rejects changed checkpoint',()=>{
  const dir=mkdtempSync(join(tmpdir(),'contextodian-tsa-test-'));
  const run=(...args)=>execFileSync('openssl',args,{cwd:dir,stdio:['ignore','pipe','pipe']});
  const write=(name,data)=>writeFileSync(join(dir,name),data);
  try {
    run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','tsa.key','-out','tsa.pem','-days','1',
      '-subj','/CN=Contextodian test TSA','-addext','extendedKeyUsage=critical,timeStamping',
      '-addext','basicConstraints=critical,CA:FALSE','-addext','keyUsage=critical,digitalSignature');
    write('serial','01\n');
    write('tsa.cnf',`[tsa]
default_tsa=service
[service]
serial=serial
signer_cert=tsa.pem
signer_key=tsa.key
signer_digest=sha256
default_policy=1.2.3.4.1
digests=sha256
accuracy=secs:1
ordering=yes
tsa_name=yes
ess_cert_id_chain=no
`);
    const signer=signerFromPrivateJwk(generateKeyPairSync('ed25519').privateKey.export({format:'jwk'}));
    const anchor={checkpoint:signer.attestCheckpoint({tenant_id:'default',seq:0,hash:'0'.repeat(64),at:new Date().toISOString()}),
      public_key:signer.publicKeyJwk,pin:signer.keyId};
    write('anchor.json',JSON.stringify(anchor));
    write('data','contextodian/audit-timestamp/v1\n'+canonical(anchor.checkpoint));
    run('ts','-query','-data','data','-sha256','-cert','-out','query.tsq');
    run('ts','-reply','-config','tsa.cnf','-queryfile','query.tsq','-out','response.tsr');
    const verify=()=>execFileSync(process.execPath,[cli,'verify','anchor.json','response.tsr','tsa.pem'],{cwd:dir,stdio:['ignore','pipe','pipe']});
    assert.match(verify().toString(),/Granted/);
    anchor.checkpoint=signer.attestCheckpoint({tenant_id:'default',seq:1,hash:'a'.repeat(64),at:new Date().toISOString()});
    write('anchor.json',JSON.stringify(anchor));
    assert.throws(verify);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
