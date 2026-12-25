import { createPublicKey, sign, randomUUID } from 'node:crypto';
import { canonical, hash, promptHash } from '../../backend/src/trust/protocol.js';

export function signIntent(intent, privateKey) {
  return sign(null,Buffer.from('contextodian/intent/v1\n'+canonical(intent)),
    privateKey).toString('base64url');
}
export function signerFingerprint(publicJwk) { return hash('signer-key',publicJwk); }
// RC2: bind a model execution (model, prompt hash, output limit) into the signed intent.
export function executionBinding({model,prompt,max_output_tokens}) {
  return {model,prompt_hash:promptHash(prompt),max_output_tokens};
}
export function createContextodianClient({apiUrl='http://127.0.0.1:4000',apiKey,fetchImpl=fetch}={}) {
  const endpoint=new URL(apiUrl);
  if(!apiKey || typeof apiKey!=='string' || apiKey.length<24)throw Error('Workspace API key is required');
  if(endpoint.username || endpoint.password || endpoint.search || endpoint.hash ||
      endpoint.pathname!=='/' || (endpoint.protocol!=='https:' &&
      !(endpoint.protocol==='http:' && ['127.0.0.1','localhost','[::1]'].includes(endpoint.hostname))))
    throw Error('Use HTTPS for remote servers, or local HTTP loopback');
  async function request(path,body) {
    const response=await fetchImpl(endpoint.origin+path,{
      method:body?'POST':'GET',headers:{Authorization:'Bearer '+apiKey,'Content-Type':'application/json'},
      body:body?JSON.stringify(body):undefined});
    const payload=await response.json();
    if(!response.ok)throw Error('Contextodian '+response.status+': '+String(payload.error||'request failed'));
    return payload;
  }
  return {
    listSources:()=>request('/v1/sources'),
    registerSigner:async(name,privateKey)=>{
      const public_key=createPublicKey(privateKey).export({format:'jwk'});
      const agent=await request('/v2/agents',{name,public_key});
      return {...agent,key_fingerprint:signerFingerprint(public_key)};
    },
    admitSigned:async({agent_id,task,source_ids,max_tokens=500,privateKey,execution})=>{
      const intent={agent_id,task,source_ids,max_tokens,nonce:randomUUID(),
        expires_at:new Date(Date.now()+120000).toISOString(),...(execution?{execution}:{})};
      return request('/v2/intents',{intent,signature:signIntent(intent,privateKey)});
    },
    execute:intent_id=>request('/v2/context',{intent_id}),
    verify:intent_id=>request('/v2/receipts/'+encodeURIComponent(intent_id)+'/verify'),
    exportProof:intent_id=>request('/v2/receipts/'+encodeURIComponent(intent_id)+'/export'),
    serverKey:()=>request('/v2/server-key'),
    executeModel:({intent_id,model,prompt,max_output_tokens})=>request('/v2/models/ollama/chat',{intent_id,model,prompt,max_output_tokens})
  };
}
