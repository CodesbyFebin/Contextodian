// Explicit opt-in; legacy v1/v2 deterministic receipt reconstruction remains unchanged.
import { encodingForModel } from 'js-tiktoken';
import { createHash } from 'node:crypto';
const supported = new Set(['gpt-4o','gpt-4o-mini','gpt-4','gpt-3.5-turbo']);
const cache = new Map();
const terms = text => new Set(String(text).toLowerCase().match(/[\p{L}\p{N}_]+/gu) || []);
export function modelTokenCount(model, text) {
  if (!supported.has(model)) throw new Error('Unsupported tokenizer model');
  if (!cache.has(model)) cache.set(model,encodingForModel(model));
  return cache.get(model).encode(String(text),[],[]).length;
}
export function optimizeModelContext({task, sources, maxTokens, model}) {
  if (typeof task !== 'string' || !task.trim() || !Array.isArray(sources) || sources.length > 200 ||
    !Number.isInteger(maxTokens) || maxTokens < 1 || maxTokens > 32000) throw Error('Invalid optimization request');
  const count = text => modelTokenCount(model,text);
  const words=terms(task), seen=new Set(), covered=new Set(), facts=[];
  const candidates=[];
  let totalChars=0;
  const raw=sources.map((s,i)=>{
    if (!s || typeof (s.text ?? s.content) !== 'string') throw Error('Invalid source');
    const text=s.text ?? s.content;
    totalChars += text.length;
    if(totalChars > 200000) throw Error('Optimization input exceeds 200k characters');
    for (const excerpt of text.replace(/[\w.+-]+@[\w.-]+\.[a-z]{2,}/gi,'[EMAIL]')
      .replace(/\b(?:sk|ghp)_[\w-]{12,}\b/g,'[SECRET]').split(/\n+|(?<=[.!?])\s+/)) {
      const normalized=excerpt.trim(), dedup=normalized.toLowerCase().replace(/\s+/g,' ');
      if (!normalized || seen.has(dedup)) continue;
      seen.add(dedup);
      const hits=[...terms(normalized)].filter(x=>words.has(x));
      if(hits.length) {
        if(candidates.length >= 256) throw Error('Optimization exceeds 256 matching excerpts');
        candidates.push({source:String(s.id ?? s.file ?? i),text:normalized,hits,cost:Math.max(1,count(normalized))});
      }
    }
    return text;
  });
  // Prefer uncovered task terms, then all matching terms per incremental token.
  // Entire excerpts are retained; no partial sentence or fabricated summary.
  const serialize = items => items.length ? JSON.stringify(items) : '';
  while(candidates.length) {
    let best=-1, score=-1;
    for(let i=0;i<candidates.length;i++) {
      const {hits,cost}=candidates[i];
      const utility=(hits.filter(x=>!covered.has(x)).length*3+hits.length)/cost;
      if(utility>score){best=i;score=utility;}
    }
    if(best<0)break;
    const {hits,cost,...fact}=candidates.splice(best,1)[0];
    if(count(serialize([...facts,fact])) > maxTokens) continue;
    facts.push(fact); hits.forEach(x=>covered.add(x));
  }
  const context=serialize(facts);
  return {pack:{goal:task,key_facts:facts,context},before:{tokens:count(raw.join('\n'))},after:{tokens:count(context)},
    token_method:'js-tiktoken@1.0.21:'+model, optimization:'query-term-coverage/v1',
    coverage:words.size ? covered.size/words.size : 0, certified:false,
    checks:{token_cap:count(context)<=maxTokens, task_success:'not evaluated', contradictions:'not evaluated'},
    digest:createHash('sha256').update(context).digest('hex'),
    warnings:['Token count covers serialized context only, not provider message framing or output.']};
}
