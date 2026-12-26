'use client';
import { useEffect, useState } from 'react';

const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const TABS = ['Overview', 'Incidents', 'Vulnerabilities', 'Repairs', 'Timeline'];
const time = (ts) => new Date(ts * 1000).toLocaleTimeString();

export default function Dashboard() {
  const [key, setKey] = useState(''), [draft, setDraft] = useState('');
  const [tab, setTab] = useState('Overview'), [data, setData] = useState(null), [error, setError] = useState('');

  const call = (path, method = 'GET') =>
    fetch(`${API}/projects/demo${path}`, { method, headers: { 'x-admin-key': key } }).then(async (r) => {
      const body = await r.json();
      if (!r.ok) throw new Error(body.detail);
      return body;
    });

  // Poll every 2 seconds. The admin key stays in memory only.
  useEffect(() => {
    if (!key) return;
    const load = () => call('/state').then((d) => { setData(d); setError(''); }).catch((e) => setError(e.message));
    load();
    const id = setInterval(load, 2000);
    return () => clearInterval(id);
  }, [key]);

  if (!data) return (
    <main>
      <h1>Phoenix</h1><p>Detect. Investigate. Repair.</p>
      <form onSubmit={(e) => { e.preventDefault(); setKey(draft); }}>
        <input type="password" placeholder="Admin key" value={draft} onChange={(e) => setDraft(e.target.value)} />{' '}
        <button>Open dashboard</button>
      </form>
      <p className="del">{error}</p>
    </main>
  );

  const incidents = data.events.filter((e) => e.rule);
  const open = data.findings.filter((f) => f.status !== 'applied');
  const approve = (id) => call(`/findings/${id}/approve`, 'POST').catch((e) => alert(e.message));

  return (
    <main>
      <h1>Phoenix</h1>
      <nav>{TABS.map((t) => <button key={t} aria-pressed={t === tab} onClick={() => setTab(t)}>{t}</button>)}</nav>
      <p className="del">{error}</p>
      {tab === 'Overview' && <>
        <h2 className={open.length ? 'del' : 'add'}>{open.length ? 'Action needed' : 'No open vulnerabilities'}</h2>
        <p>{data.events.length} logins seen, {incidents.length} suspicious, {open.length} open findings.</p>
      </>}
      {tab === 'Incidents' && incidents.map((e) => (
        <article key={e.id}><b className="del">{e.rule}</b><br />{time(e.ts)} from {e.ip}, HTTP {e.status}
          <pre>{e.username}</pre></article>))}
      {tab === 'Vulnerabilities' && data.findings.map((f) => (
        <article key={f.id}><b>{f.message}</b><br />{f.file}:{f.line} ({f.status.replace('_', ' ')})</article>))}
      {tab === 'Repairs' && data.findings.map((f) => (
        <article key={f.id}>
          <b>{f.file}: {f.status.replace('_', ' ')}</b>
          {f.diff && <pre>{f.diff.split('\n').map((l, i) =>
            <div key={i} className={l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : ''}>{l || ' '}</div>)}</pre>}
          {f.original && <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(320px,1fr))', gap: 8 }}>
            <div>Original<pre>{f.original}</pre></div><div>Patched<pre>{f.patched}</pre></div></div>}
          {f.status === 'applied' && <button onClick={() => call(`/findings/${f.id}/retest`, 'POST').then((r) => alert(r.logs)).catch((e) => alert(e.message))}>Re-run tests</button>}
          {f.logs && <pre>{f.logs}</pre>}
          {f.status === 'awaiting_approval' && <button className="approve" onClick={() => approve(f.id)}>Approve patch</button>}
        </article>))}
      {tab === 'Timeline' && data.timeline.map((t) => <article key={t.id}>{time(t.ts)}: {t.message}</article>)}
    </main>
  );
}
