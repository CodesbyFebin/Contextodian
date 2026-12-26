import test from 'node:test';
import assert from 'node:assert/strict';
import { modelTokenCount, optimizeModelContext } from '../src/services/model-context.js';
test('model BPE tokenization and quality-aware selection preserve exact cap and source references',()=>{
  assert.equal(modelTokenCount('gpt-4','hello world'),2);
  assert.notEqual(modelTokenCount('gpt-4','お誕生日おめでとう'),modelTokenCount('gpt-4o','お誕生日おめでとう'));
  assert.throws(()=>modelTokenCount('llama3.2:1b','hello'));
  const input={task:'retry timeout',sources:[{id:'a',text:'Retry once. Retry once. Retry twice. Timeout 10 seconds.'}],maxTokens:45,model:'gpt-4o'};
  const result=optimizeModelContext(input);
  assert.equal(result.coverage,1);
  assert.ok(result.after.tokens<=45);
  assert.equal(result.after.tokens,modelTokenCount(input.model,result.pack.context));
  assert.deepEqual(result,optimizeModelContext(input));
  assert.ok(result.pack.key_facts.every(f=>f.source==='a'));
});
test('v1 opt-in model tokenization persists the result without changing legacy default',async()=>{
  const { startApp }=await import('./support/fixture.mjs');
  const app=await startApp();
  try{
    const body={task:'retry timeout',sources:[{id:'a',text:'Retry once. Timeout 10 seconds.'}],max_tokens:100};
    const legacy=await app.request('/v1/context',{body});
    assert.equal(legacy.status,200);
    assert.equal(legacy.data.token_method,'UTF-8 bytes / 4 estimate');
    const optimized=await app.request('/v1/context',{body:{...body,tokenizer_model:'gpt-4o'}});
    assert.equal(optimized.status,200);
    assert.equal(optimized.data.token_method,'js-tiktoken@1.0.21:gpt-4o');
    assert.equal(optimized.data.coverage,1);
  }finally{await app.close();}
});
