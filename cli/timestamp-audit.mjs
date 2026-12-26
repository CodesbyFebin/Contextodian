#!/usr/bin/env node
// Independent RFC 3161 timestamp acquisition and verification for a signed checkpoint.
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { canonical } from '../backend/src/trust/protocol.js';
import { verifyCheckpoint } from '../backend/src/audit.js';

const [mode, anchorPath, responsePath, caPath, tsaUrl] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), 'contextodian-ts-'));
const run = args => execFileSync('openssl', args, { timeout: 15000, stdio:['ignore','pipe','pipe'] });
// fetch() reports a network failure as "fetch failed" and hides the reason in error.cause.
const describe = error => {
  const cause = error?.cause;
  const detail = cause?.code || cause?.errno || cause?.message || '';
  return error?.message + (detail ? ' (' + detail + ')' : '');
};
// The public TSA is an external dependency: retry transient network and 5xx failures.
async function fetchTsa(url, query, attempts = 3) {
  let last;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const res = await fetch(url, {method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
        headers:{'content-type':'application/timestamp-query','accept':'application/timestamp-reply'},body:query});
      if (res.ok) return res;
      last = Error('TSA request failed: HTTP ' + res.status);
      if (res.status < 500) break; // a 4xx is the request, not the network: do not retry
    } catch (error) {
      last = error;
    }
    if (attempt < attempts) await new Promise(resolve => setTimeout(resolve, attempt * 2000));
  }
  throw last;
}
try {
  if (!['stamp','verify'].includes(mode) || !anchorPath || !responsePath || !caPath || (mode === 'stamp' && !tsaUrl))
    throw Error('Usage: timestamp-audit.mjs stamp|verify anchor.json response.tsr trusted-ca.pem [https://tsa.example]');
  const anchor = JSON.parse(readFileSync(anchorPath,'utf8'));
  if (!verifyCheckpoint(anchor.checkpoint, anchor.public_key) || anchor.pin !== anchor.checkpoint.key_id)
    throw Error('Invalid checkpoint or key pin');
  const data = join(dir,'checkpoint'), query = join(dir,'query.tsq');
  writeFileSync(data, 'contextodian/audit-timestamp/v1\n'+canonical(anchor.checkpoint));
  if (mode === 'stamp') {
    // tsaUrl may list several comma-separated public TSAs: the first reachable one that
    // returns a valid RFC 3161 reply is used. A public TSA is an external dependency.
    const candidates = tsaUrl.split(',').map(x => x.trim()).filter(Boolean).map(value => {
      const url = new URL(value);
      if (url.protocol !== 'https:' || url.username || url.password) throw Error('HTTPS TSA required: ' + value);
      return url;
    });
    if (!candidates.length) throw Error('At least one HTTPS TSA URL is required');
    run(['ts','-query','-data',data,'-sha256','-cert','-out',query]);
    const queryBytes = readFileSync(query);
    let res, lastError;
    for (const url of candidates) {
      try { res = await fetchTsa(url, queryBytes); break; }
      catch (error) { lastError = error; console.error('TSA unreachable:', url.origin + url.pathname, describe(error)); }
    }
    if (!res) throw lastError;
    if (!res.headers.get('content-type')?.toLowerCase().startsWith('application/timestamp-reply'))
      throw Error('TSA request failed: unexpected content-type ' + res.headers.get('content-type'));
    const reader = res.body.getReader(); let size=0; const chunks=[];
    for (;;) { const {done,value}=await reader.read(); if(done)break; size+=value.length;
      if(size>1048576){await reader.cancel();throw Error('TSA reply too large');} chunks.push(value); }
    const candidate=join(dir,'response.tsr');
    writeFileSync(candidate,Buffer.concat(chunks));
    // Nonce and message imprint verified against the original query before saving.
    run(['ts','-verify','-queryfile',query,'-in',candidate,'-CAfile',caPath]);
    writeFileSync(responsePath,readFileSync(candidate),{flag:'wx',mode:0o600});
  }
  run(['ts','-verify','-data',data,'-in',responsePath,'-CAfile',caPath]);
  console.log(run(['ts','-reply','-in',responsePath,'-text']).toString());
} catch (error) {
  console.error('Timestamp verification failed:', describe(error)); process.exitCode=1;
} finally { rmSync(dir,{recursive:true,force:true}); }
