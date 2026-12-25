import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonical, hash, proofCoreOf } from './protocol.js';

// RC1: receipts are signed by a server-held Ed25519 key. The key id is the SHA-256
// fingerprint of the public JWK, so an offline verifier can pin it before trusting a receipt.
export function createServerSigner({ privateKey, publicKeyJwk }) {
  const keyId = hash('signer-key', publicKeyJwk);
  return {
    keyId,
    publicKeyJwk,
    attest(record) {
      const issued_at = new Date().toISOString();
      const payload = {
        protocol: 'contextodian/receipt/v1',
        key_id: keyId,
        intent_id: record.id,
        tenant_id: record.tenant_id ?? null,
        state: record.state,
        proof_hash: hash('proof', proofCoreOf(record.proof)),
        issued_at
      };
      const signature = sign(null, Buffer.from('contextodian/receipt/v1\n' + canonical(payload)), privateKey)
        .toString('base64url');
      return { protocol: 'contextodian/receipt/v1', alg: 'Ed25519', key_id: keyId, issued_at, payload, signature };
    }
  };
}

export function loadOrCreateServerSigner({ dataDir, env = process.env } = {}) {
  let privateJwk, publicJwk;
  if (env.CONTEXTODIAN_SERVER_SIGNING_KEY_JWK) {
    let parsed;
    try { parsed = JSON.parse(env.CONTEXTODIAN_SERVER_SIGNING_KEY_JWK); }
    catch { throw Error('CONTEXTODIAN_SERVER_SIGNING_KEY_JWK must be a JSON Ed25519 private JWK'); }
    if (parsed?.kty !== 'OKP' || parsed?.crv !== 'Ed25519' || typeof parsed.d !== 'string')
      throw Error('CONTEXTODIAN_SERVER_SIGNING_KEY_JWK must be an Ed25519 private JWK');
    privateJwk = parsed;
  } else {
    if (!dataDir) throw Error('dataDir or CONTEXTODIAN_SERVER_SIGNING_KEY_JWK is required for receipt signing');
    const file = join(dataDir, 'server-signing-key.json');
    if (existsSync(file)) {
      const stored = JSON.parse(readFileSync(file, 'utf8'));
      privateJwk = stored.private_jwk ?? stored;
    } else {
      mkdirSync(dataDir, { recursive: true });
      const pair = generateKeyPairSync('ed25519');
      privateJwk = pair.privateKey.export({ format: 'jwk' });
      publicJwk = pair.publicKey.export({ format: 'jwk' });
      writeFileSync(file, JSON.stringify({ private_jwk: privateJwk, public_jwk: publicJwk }, null, 2), { mode: 0o600 });
    }
  }
  const privateKey = createPrivateKey({ key: privateJwk, format: 'jwk' });
  publicJwk ??= createPublicKey(privateKey).export({ format: 'jwk' });
  return createServerSigner({ privateKey, publicKeyJwk: publicJwk });
}
