import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { engineerContext } from '../src/services/context-engine.js';
const endpoint='http://127.0.0.1:11434';
const [model,expectedDigest]=process.argv.slice(2);
if(!model || !/^(sha256:)?[a-f0-9]{64}$/.test(expectedDigest??'')) throw Error('Usage: model-benchmark.mjs MODEL EXACT_OLLAMA_DIGEST');
const tags=await (await fetch(endpoint+'/api/tags',{signal:AbortSignal.timeout(10000)})).json();
const selected=tags.models.find(m=>m.name===model);
assert.equal(selected?.digest?.replace(/^sha256:/,''),expectedDigest.replace(/^sha256:/,''),'Model digest mismatch');
const cases=[
  {question:'What is the retry timeout?',fact:'The retry timeout is 17 seconds.',answer:'17'},
  {question:'What is the cache expiration?',fact:'The cache expiration is 43 minutes.',answer:'43'},
  {question:'What is the retention period?',fact:'The retention period is 29 days.',answer:'29'},
  {question:'What is the worker concurrency?',fact:'The worker concurrency is 13.',answer:'13'},
  {question:'What is the maximum batch size?',fact:'The maximum batch size is 71 records.',answer:'71'}
];
const rows=[];
for(const {question,fact,answer} of cases){
  const source={id:'runbook',text:Array(100).fill('The monitoring service logs a heartbeat on the backup network.').join('\n')+'\n'+fact};
  const result=engineerContext({task:question,sources:[source],maxTokens:200});
  for(const [variant,context] of [['full',source.text],['compressed',result.pack.context]]){
    const start=performance.now();
    const response=await fetch(endpoint+'/api/generate',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({model,prompt:context+'\n'+question+' Answer only with the number.',stream:false,
        options:{temperature:0,seed:42,num_predict:24,num_ctx:4096}}),signal:AbortSignal.timeout(180000)});
    assert.ok(response.ok,'Ollama returned '+response.status);
    const data=await response.json();
    assert.equal(data.done,true);
    assert.equal(typeof data.response,'string');
    rows.push({question,variant,expected:answer,actual:data.response.trim(),correct:data.response.trim()===answer,
      wall_ms:performance.now()-start,prompt_tokens:data.prompt_eval_count,output_tokens:data.eval_count,
      provider_total_ns:data.total_duration});
  }
}
console.log(JSON.stringify({model,digest:selected.digest,node:process.version,platform:process.platform,arch:process.arch,
  seed:42,rows,accuracy:Object.fromEntries(['full','compressed'].map(v=>[v,rows.filter(r=>r.variant===v&&r.correct).length/cases.length]))},null,2));
