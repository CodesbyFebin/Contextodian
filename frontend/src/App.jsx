import { useState } from 'react';

const tabs=['Engineer','Proof Gate','Vault','Agents','Factory','Marketplace','History','Usage','Local AI'];
const paths={Vault:'v1/sources',Agents:'v1/agents',Marketplace:'v1/marketplace',
  History:'v1/runs',Usage:'v1/billing/usage'};
const canon=v=>{
  if(Array.isArray(v)) return '['+v.map(canon).join(',')+']';
  if(v!==null && typeof v==='object')
    return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}';
  return JSON.stringify(v);
};
const asBase64url=buffer=>{
  const bytes=new Uint8Array(buffer);
  let binary='';
  for(const b of bytes)binary+=String.fromCharCode(b);
  return btoa(binary).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
};
export default function App(){
  const [tab,setTab]=useState('Engineer');
  const [key,setKey]=useState('');
  const [name,setName]=useState('');
  const [value,setValue]=useState('');
  const [budget,setBudget]=useState(500);
  const [output,setOutput]=useState(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  const [intentId,setIntentId]=useState('');
  const [model,setModel]=useState('llama3.2:1b');
  async function request(path,body,method){
    const res=await fetch('/'+path,{
      method:method||(body?'POST':'GET'),
      headers:{'Content-Type':'application/json',Authorization:'Bearer '+key},
      body:body?JSON.stringify(body):undefined
    });
    const json=await res.json();
    if(!res.ok)throw Error(json.error||'Request failed');
    return json;
  }
  async function perform(fn){
    setBusy(true);setError('');
    try{setOutput(await fn())}catch(e){setError(e.message)}finally{setBusy(false)}
  }
  const api=(path,body,method)=>perform(()=>request(path,body,method));
  const group=paths[tab];
  async function proofRun(){
    if(!globalThis.crypto?.subtle) throw Error('Secure browser context required for Web Crypto signing');
    const sources=await request('v1/sources');
    if(!Array.isArray(sources)||!sources.length)throw Error('First add at least one document in Vault');
    const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
    const public_key=await crypto.subtle.exportKey('jwk',pair.publicKey);
    const agent=await request('v2/agents',{name:'Contextodian browser session',public_key});
    const intent={agent_id:agent.id,task:value,source_ids:sources.slice(0,50).map(s=>s.id),
      max_tokens:budget,nonce:crypto.randomUUID(),
      expires_at:new Date(Date.now()+120000).toISOString()};
    const signed=new TextEncoder().encode('contextodian/intent/v1\n'+canon(intent));
    const signature=asBase64url(await crypto.subtle.sign('Ed25519',pair.privateKey,signed));
    const admitted=await request('v2/intents',{intent,signature});
    const executed=await request('v2/context',{intent_id:admitted.id});
    setIntentId(admitted.id);
    const verified=await request('v2/receipts/'+encodeURIComponent(admitted.id)+'/verify');
    return {admission:admitted,execution:executed,independent_recheck:verified};
  }
  return <div className="shell">
    <aside>
      <div className="brand">◈ <strong>Contextodian</strong></div>
      <small>CONTEXT INFRASTRUCTURE FOR AI</small>
      <nav>{tabs.map(t=><button key={t} className={tab===t?'active':''} onClick={()=>{
        setTab(t);setOutput(null);setError('');setName('');setValue('');
      }}>{t}</button>)}</nav>
      <p className="sidebar-note">Evidence-first context infrastructure.<br/>100:10 is a target, not a guarantee.</p>
    </aside>
    <main>
      <header><span>WORKSPACE / {tab.toUpperCase()}</span>
        <input aria-label="Workspace API key" type="password" autoComplete="off"
          placeholder="Workspace API key" value={key} onChange={e=>setKey(e.target.value)}/>
      </header>
      <h1>{tab}</h1>
      <p className="muted">{tab==='Proof Gate'?
        'Intent → Sign → Admit → Execute → Observe → Verify → Evidence':
        'Retrieve. Engineer. Compress. Verify. Deliver.'}</p>
      {['Engineer','Proof Gate','Factory'].includes(tab)&&<section>
        <label>{tab==='Factory'?'Tasks — one per line':'Task'}</label>
        <textarea value={value} onChange={e=>setValue(e.target.value)}
          placeholder="Describe what your agents need to accomplish"/>
        <label>Maximum estimated context tokens (1–4000 for Proof Gate)</label>
        <input type="number" min="1" max={tab==='Proof Gate'?4000:32000}
          value={budget} onChange={e=>setBudget(Number(e.target.value))}/>
        {tab==='Proof Gate'&&<p className="muted">
          Signs a short-lived intent using an ephemeral browser Ed25519 key, admits selected
          Vault sources, runs context engineering, then rechecks the receipt.
          The private key stays in this browser session. VERIFIED means integrity, not semantic accuracy.
        </p>}
        <button disabled={busy||!value.trim()} onClick={()=>
          tab==='Proof Gate'?perform(proofRun):api(tab==='Engineer'?'v1/context':'v1/factory/run',
            tab==='Engineer'?{task:value,max_tokens:budget}:
              {tasks:value.split('\n').filter(x=>x.trim()),max_tokens:budget})
        }>{busy?'Processing…':tab==='Proof Gate'?'Sign, admit and verify':
          tab==='Factory'?'Run factory':'Engineer context'}</button>
      </section>}
      {['Vault','Agents','Marketplace'].includes(tab)&&<section>
        <label>Name</label><input value={name} onChange={e=>setName(e.target.value)}/>
        <label>{tab==='Vault'?'Source text':tab==='Agents'?'Model identifier':'Existing context run ID'}</label>
        <textarea value={value} onChange={e=>setValue(e.target.value)}/>
        <button disabled={busy||!name.trim()||!value.trim()} onClick={()=>api(group,{
          name,[tab==='Vault'?'text':tab==='Agents'?'model':'run_id']:value
        })}>Save {tab==='Vault'?'source':tab==='Agents'?'agent':'pack'}</button>
      </section>}
      {tab==='Local AI'&&<section>
        <h2>Local Ollama inference</h2>
        <p className="muted">Requires a configured local Ollama server and ENABLE_OLLAMA=1. No cloud calls or simulated completions.</p>
        <label>Verified intent ID</label>
        <input value={intentId} onChange={e=>setIntentId(e.target.value)} placeholder="Run Proof Gate first"/>
        <label>Installed Ollama model</label><input value={model} onChange={e=>setModel(e.target.value)}/>
        <label>Question</label><textarea value={value} onChange={e=>setValue(e.target.value)}/>
        <button disabled={busy||!intentId||!value.trim()} onClick={()=>api('v2/models/ollama/chat',
          {intent_id:intentId,model,prompt:value,max_output_tokens:256})}>Ask local model</button>
      </section>}
      {group&&<button disabled={busy} className="secondary" onClick={()=>api(group)}>Refresh {tab}</button>}
      {error&&<p role="alert" className="error">{error}</p>}
      {output&&<section>
        {output.before&&<h2>{output.before.tokens} → {output.after.tokens} estimated tokens</h2>}
        {output.execution&&<h2>Lifecycle: {output.execution.state} — {output.independent_recheck?.verification?.ok?'Integrity verified':'Unverified'}</h2>}
        <button className="secondary" onClick={()=>navigator.clipboard.writeText(
          JSON.stringify(output.pack||output,null,2))}>Copy JSON</button>
        <pre>{JSON.stringify(output,null,2)}</pre>
      </section>}
    </main>
  </div>;
}
