import { useState } from 'react';
const tabs = ['Engineer', 'Vault', 'Agents', 'Factory', 'Marketplace', 'History', 'Usage', 'Local AI'];
const paths = { Vault: 'sources', Agents: 'agents', Marketplace: 'marketplace', History: 'runs', Usage: 'billing/usage' };
export default function App() {
  const [tab, setTab] = useState('Engineer');
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [value, setValue] = useState('');
  const [budget, setBudget] = useState(500);
  const [output, setOutput] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function api(path, body, method) {
    setBusy(true); setError('');
    try {
      const res = await fetch('/v1/' + path, {
        method: method || (body ? 'POST' : 'GET'),
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key },
        body: body ? JSON.stringify(body) : undefined
      });
      const json = await res.json();
      if (!res.ok) throw Error(json.error || 'Request failed');
      setOutput(json);
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  const group = paths[tab];
  return <div className="shell">
    <aside>
      <div className="brand">◈ <strong>Contextodian</strong></div>
      <small>CONTEXT INFRASTRUCTURE FOR AI</small>
      <nav>{tabs.map(t => <button key={t} className={tab === t ? 'active' : ''} onClick={() => {
        setTab(t); setOutput(null); setError(''); setName(''); setValue('');
      }}>{t}</button>)}</nav>
      <p className="sidebar-note">Evidence-first context packs<br/>100:10 is a target, not a guarantee.</p>
    </aside>
    <main>
      <header><span>WORKSPACE / {tab.toUpperCase()}</span><input aria-label="Workspace API key" type="password" autoComplete="off" placeholder="Workspace API key" value={key} onChange={e => setKey(e.target.value)} /></header>
      <h1>{tab}</h1><p className="muted">Retrieve. Engineer. Compress. Verify. Deliver.</p>
      {['Engineer', 'Factory'].includes(tab) && <section>
        <label>{tab === 'Engineer' ? 'Task' : 'Tasks — one per line'}</label>
        <textarea value={value} onChange={e => setValue(e.target.value)} placeholder="Describe what your agents need to accomplish"/>
        <label>Maximum estimated context tokens</label>
        <input type="number" min="1" max="32000" value={budget} onChange={e => setBudget(Number(e.target.value))}/>
        <button disabled={busy || !value.trim()} onClick={() => api(tab === 'Engineer' ? 'context' : 'factory/run',
          tab === 'Engineer' ? { task: value, max_tokens: budget } : { tasks: value.split('\n').filter(x => x.trim()), max_tokens: budget })}>
          {busy ? 'Engineering…' : 'Engineer context'}
        </button>
      </section>}
      {['Vault', 'Agents', 'Marketplace'].includes(tab) && <section>
        <label>Name</label><input value={name} onChange={e => setName(e.target.value)}/>
        <label>{tab === 'Vault' ? 'Source text' : tab === 'Agents' ? 'Model identifier' : 'Existing context run ID'}</label>
        <textarea value={value} onChange={e => setValue(e.target.value)}/>
        <button disabled={busy || !name.trim() || !value.trim()} onClick={() => api(group, {
          name, [tab === 'Vault' ? 'text' : tab === 'Agents' ? 'model' : 'run_id']: value
        })}>Save {tab === 'Vault' ? 'source' : tab === 'Agents' ? 'agent' : 'pack'}</button>
      </section>}
      {group && <button disabled={busy} className="secondary" onClick={() => api(group)}>Refresh {tab}</button>}
      {tab === 'Local AI' && <section><h2>Local inference</h2><p>Not configured in this MVP. Export engineered context for an Ollama or WebLLM integration. No simulated inference.</p></section>}
      {error && <p role="alert" className="error">{error}</p>}
      {output && <section>
        {output.before && <h2>{output.before.tokens} → {output.after.tokens} estimated tokens</h2>}
        <button className="secondary" onClick={() => navigator.clipboard.writeText(JSON.stringify(output.pack || output, null, 2))}>Copy JSON</button>
        <pre>{JSON.stringify(output, null, 2)}</pre>
      </section>}
    </main>
  </div>;
}
