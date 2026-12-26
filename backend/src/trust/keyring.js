import { generateKeyPairSync } from 'node:crypto';
import { closeSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync,
  unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hash } from './protocol.js';
import { signerFromPrivateJwk } from './signing.js';

// RC2 server key lifecycle. One Ed25519 key is active for signing; every key ever used
// is kept in a registry (one file per key id) so historical receipts still verify after
// rotation. Revoked keys verify nothing.
//
// Concurrency: a key file is written to a temp path and linked into place with link(2),
// which fails atomically if the file exists. Rotation and revocation take an exclusive
// lock file so two processes cannot rotate at the same time.
const KEY_FILE = /^[0-9a-f]{64}\.json$/;
const LOCK_STALE_MS = 30000;

const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export function createKeyring({ dataDir, env = process.env } = {}) {
  if (!dataDir) throw Error('dataDir is required for the server key registry');
  const dir = join(dataDir, 'server-keys');
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  function withLock(work) {
    const lockPath = join(dir, '.lock');
    const start = Date.now();
    for (;;) {
      try { closeSync(openSync(lockPath, 'wx', 0o600)); break; }
      catch (error) {
        if (error.code !== 'EEXIST') throw error;
        try {
          if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) { unlinkSync(lockPath); continue; }
        } catch {}
        if (Date.now() - start > 5000) throw Error('Server key registry is locked by another process');
        sleep(25);
      }
    }
    try { return work(); } finally { try { unlinkSync(lockPath); } catch {} }
  }

  function readEntries() {
    const entries = new Map();
    for (const name of readdirSync(dir)) {
      if (!KEY_FILE.test(name)) continue;
      try {
        const entry = JSON.parse(readFileSync(join(dir, name), 'utf8'));
        if (entry?.key_id === name.slice(0, -5) && entry.private_jwk && entry.public_jwk) entries.set(entry.key_id, entry);
      } catch {}
    }
    return entries;
  }

  // Exclusive, atomic create: link(2) fails with EEXIST if another process won the race.
  function createEntry(entry) {
    const path = join(dir, entry.key_id + '.json');
    const tmp = join(dir, `.tmp-${entry.key_id}-${process.pid}-${Date.now()}`);
    writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 });
    try { linkSync(tmp, path); return true; }
    catch (error) { if (error.code === 'EEXIST') return false; throw error; }
    finally { try { unlinkSync(tmp); } catch {} }
  }

  function writeEntry(entry) {
    const tmp = join(dir, `.tmp-${entry.key_id}-${process.pid}-${Date.now()}`);
    writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 });
    renameSync(tmp, join(dir, entry.key_id + '.json'));
  }

  const entryFor = privateJwk => {
    const signer = signerFromPrivateJwk(privateJwk);
    return { key_id: signer.keyId, public_jwk: signer.publicKeyJwk, private_jwk: privateJwk,
      created_at: new Date().toISOString(), status: 'active', retired_at: null, revoked_at: null };
  };

  function ensureInitialKey() {
    if (readEntries().size) return;
    withLock(() => {
      if (readEntries().size) return; // another process created one while we waited
      let entry;
      if (env.CONTEXTODIAN_SERVER_SIGNING_KEY_JWK) {
        let parsed;
        try { parsed = JSON.parse(env.CONTEXTODIAN_SERVER_SIGNING_KEY_JWK); }
        catch { throw Error('CONTEXTODIAN_SERVER_SIGNING_KEY_JWK must be a JSON Ed25519 private JWK'); }
        if (parsed?.kty !== 'OKP' || parsed?.crv !== 'Ed25519' || typeof parsed.d !== 'string')
          throw Error('CONTEXTODIAN_SERVER_SIGNING_KEY_JWK must be an Ed25519 private JWK');
        entry = entryFor(parsed);
      } else {
        const legacy = join(dataDir, 'server-signing-key.json');
        let privateJwk;
        try { privateJwk = JSON.parse(readFileSync(legacy, 'utf8')).private_jwk; } catch {}
        if (privateJwk) {
          // RC1 installations keep their key: importing it preserves every receipt they signed.
          entry = entryFor(privateJwk);
          entry.imported_from = 'server-signing-key.json';
        } else {
          const pair = generateKeyPairSync('ed25519');
          entry = entryFor(pair.privateKey.export({ format: 'jwk' }));
        }
      }
      createEntry(entry);
    });
  }

  function activeEntry() {
    const entries = [...readEntries().values()].filter(e => e.status === 'active');
    if (!entries.length) return null;
    entries.sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0));
    return entries[0];
  }

  ensureInitialKey();

  return {
    dir,
    // The signer currently used for new attestations.
    activeSigner() {
      const entry = activeEntry();
      if (!entry) throw Error('No active server signing key');
      return signerFromPrivateJwk(entry.private_jwk);
    },
    activeKeyId() { return activeEntry()?.key_id ?? null; },
    // null for unknown or revoked keys: receipts signed by them stop verifying.
    publicKeyFor(keyId) {
      if (typeof keyId !== 'string') return null;
      const entry = readEntries().get(keyId);
      if (!entry || entry.status === 'revoked') return null;
      return entry.public_jwk;
    },
    list() {
      return [...readEntries().values()].map(({ key_id, public_jwk, status, created_at, retired_at, revoked_at }) =>
        ({ key_id, public_key: public_jwk, status, created_at, retired_at, revoked_at }));
    },
    rotate() {
      return withLock(() => {
        const previous = activeEntry();
        const pair = generateKeyPairSync('ed25519');
        const entry = entryFor(pair.privateKey.export({ format: 'jwk' }));
        if (!createEntry(entry)) throw Error('Generated key id already exists');
        if (previous) {
          const entries = readEntries();
          const old = entries.get(previous.key_id);
          old.status = 'retired';
          old.retired_at = new Date().toISOString();
          writeEntry(old);
        }
        return { key_id: entry.key_id, previous_key_id: previous?.key_id ?? null,
          public_key: entry.public_jwk, created_at: entry.created_at };
      });
    },
    revoke(keyId) {
      return withLock(() => {
        const entries = readEntries();
        const entry = entries.get(keyId);
        if (!entry) { const e = Error('Unknown server key'); e.status = 404; throw e; }
        if (entry.status === 'revoked') return { key_id: keyId, status: 'revoked' };
        if (entry.status === 'active' && [...entries.values()].filter(x => x.status === 'active').length < 2)
          { const e = Error('Refusing to revoke the only active signing key'); e.status = 409; throw e; }
        entry.status = 'revoked';
        entry.revoked_at = new Date().toISOString();
        writeEntry(entry);
        return { key_id: keyId, status: 'revoked' };
      });
    }
  };
}

export const keyFingerprint = publicJwk => hash('signer-key', publicJwk);
