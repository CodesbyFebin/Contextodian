// Generates a disposable, non-user-data checkpoint for an external TSA smoke.
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { signerFromPrivateJwk } from '../backend/src/trust/signing.js';
const [file]=process.argv.slice(2);
if(!file)throw Error('Output anchor filename required');
const signer=signerFromPrivateJwk(generateKeyPairSync('ed25519').privateKey.export({format:'jwk'}));
writeFileSync(file,JSON.stringify({checkpoint:signer.attestCheckpoint({tenant_id:'ci-public-test',seq:0,hash:'0'.repeat(64),at:new Date().toISOString()}),
  public_key:signer.publicKeyJwk,pin:signer.keyId}),{flag:'wx',mode:0o600});
