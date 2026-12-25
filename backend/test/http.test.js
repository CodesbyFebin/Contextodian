import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join,dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonical } from '../src/trust/protocol.js';
import { sign } from 'node:crypto';

test('HTTP signed-intent integration and fail-closed access',async(t)=>{
  const root=dirname(dirname(fileURLToPath(import.meta.url)));
  const dir=mkdtempSync(join(tmpdir(),'contextodian-http-'));
  const port=await new Promise((resolve,reject)=>{
    const socket=createServer();
    socket.on('error',reject);
    socket.listen(0,'127.0.0.1',()=>{const p=socket.address().port;socket.close(()=>resolve(p));});
  });
  const key='integration-test-'+randomUUID();
  const child=spawn(process.execPath,['src/server.js'],{
    cwd:root,env:{...process.env,DATABASE_URL:'',PORT:String(port),CONTEXTODIAN_API_KEY:key,
      DATA_DIR:dir,FRONTEND_URL:'http://localhost:5173'},stdio:['ignore','ignore','pipe']});
  let stderr='';child.stderr.on('data',x=>stderr+=x.toString().slice(0,1000));
  const host='http://127.0.0.1:'+port;
  async function request(path,body,authorized=true,method=body?'POST':'GET'){
    const response=await fetch(host+path,{method,
      headers:{'content-type':'application/json',...(authorized?{Authorization:'Bearer '+key}:{})},
      body:body?JSON.stringify(body):undefined});
    return {status:response.status,data:await response.json()};
  }
  try{
    let healthy=false;
    for(let i=0;i<80;i++){
      if(child.exitCode!==null)throw Error('API exited: '+stderr);
      try{const res=await fetch(host+'/health');if(res.ok){healthy=true;break;}}catch{}
      await new Promise(resolve=>setTimeout(resolve,75));
    }
    assert.equal(healthy,true,'API did not start: '+stderr);
    assert.equal((await request('/v2/agents',undefined,false)).status,401);
    const source=await request('/v1/sources',{name:'doc',text:Array(80).fill('Retry with backoff.').join('\n')});
    assert.equal(source.status,201);
    await t.test('failed v1 writes leave stored and visible data intact', async () => {
      const statePath = join(dir, 'state.json');
      const temporaryPath = statePath + '.tmp';
      const before = readFileSync(statePath, 'utf8');
      const sourcePath = '/v1/sources/' + source.data.id;
      const payload = { task: 'Retry with backoff' };
      mkdirSync(temporaryPath);
      try {
        // RC1: a failed persist is a server error (500) with a generic body, never a leaked message.
        for (const failed of [
          await request('/v1/sources', { name: 'unsaved', text: 'text' }),
          await request(sourcePath, undefined, true, 'DELETE'),
          await request('/v1/context', payload),
          await request('/v1/context/optimize', payload),
          await request('/v1/factory/run', { tasks: [payload.task, payload.task] })
        ]) {
          assert.equal(failed.status, 500);
          assert.deepEqual(failed.data, { error: 'Internal server error' });
        }
        assert.deepEqual((await request('/v1/sources')).data, [source.data]);
        assert.deepEqual((await request('/v1/runs')).data, []);
        assert.equal(readFileSync(statePath, 'utf8'), before);
      } finally {
        rmSync(temporaryPath, { recursive: true });
      }
      const retry = await request('/v1/context', payload);
      assert.equal(retry.status, 200);
      assert.deepEqual((await request('/v1/runs')).data.map(run => run.id), [retry.data.id]);
      assert.deepEqual(JSON.parse(readFileSync(statePath, 'utf8')).runs.map(run => run.id), [retry.data.id]);
    });
    const {privateKey,publicKey}=generateKeyPairSync('ed25519');
    const agent=await request('/v2/agents',{name:'http-test',
      public_key:publicKey.export({format:'jwk'})});
    assert.equal(agent.status,200);
    const intent={agent_id:agent.data.id,task:'Retry with backoff',source_ids:[source.data.id],
      max_tokens:250,nonce:randomUUID(),expires_at:new Date(Date.now()+60000).toISOString()};
    const signature=sign(null,Buffer.from('contextodian/intent/v1\n'+canonical(intent)),privateKey).toString('base64url');
    const admission=await request('/v2/intents',{intent,signature});
    assert.equal(admission.status,200);
    const execution=await request('/v2/context',{intent_id:admission.data.id});
    assert.equal(execution.data.state,'VERIFIED');
    const verification=await request('/v2/receipts/'+admission.data.id+'/verify');
    assert.equal(verification.data.verification.ok,true);
    assert.equal((await request('/v2/context',{intent_id:admission.data.id})).status,409);
    assert.equal((await request('/v2/receipts/'+admission.data.id+'/export')).status,403);
  }finally{child.kill('SIGTERM');rmSync(dir,{recursive:true,force:true});}
});
