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
try {
  if (!['stamp','verify'].includes(mode) || !anchorPath || !responsePath || !caPath || (mode === 'stamp' && !tsaUrl))
    throw Error('Usage: timestamp-audit.mjs stamp|verify anchor.json response.tsr trusted-ca.pem [https://tsa.example]');
  const anchor = JSON.parse(readFileSync(anchorPath,'utf8'));
  if (!verifyCheckpoint(anchor.checkpoint, anchor.public_key) || anchor.pin !== anchor.checkpoint.key_id)
    throw Error('Invalid checkpoint or key pin');
  const data = join(dir,'checkpoint'), query = join(dir,'query.tsq');
  writeFileSync(data, 'contextodian/audit-timestamp/v1\n'+canonical(anchor.checkpoint));
  if (mode === 'stamp') {
    const url = new URL(tsaUrl);
    if (url.protocol !== 'https:' || url.username || url.password) throw Error('HTTPS TSA required');
    run(['ts','-query','-data',data,'-sha256','-cert','-out',query]);
    const res = await fetch(url, {method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
      headers:{'content-type':'application/timestamp-query','accept':'application/timestamp-reply'},body:readFileSync(query)});
    if (!res.ok || !res.headers.get('content-type')?.toLowerCase().startsWith('application/timestamp-reply')) throw Error('TSA request failed');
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
  console.error('Timestamp verification failed:', error.message); process.exitCode=1;
} finally { rmSync(dir,{recursive:true,force:true}); }
