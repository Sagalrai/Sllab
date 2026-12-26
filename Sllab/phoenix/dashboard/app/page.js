'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';

const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const SECTIONS = [
  ['Overview', 'overview'],
  ['Projects', 'projects'],
  ['Security findings', 'findings'],
  ['AI repair', 'repair'],
  ['Verification', 'verification'],
  ['Monitoring', 'monitoring'],
  ['Settings', 'settings'],
];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const CLOSED = new Set(['verified', 'applied', 'rejected', 'rolled_back']);

const dateTime = (value) => value
  ? new Date(value * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
  : '—';
const statusName = (value = '') => value.replaceAll('_', ' ');
const severityName = (value = 'high') => value.toLowerCase();

async function request(path, key, options = {}) {
  let response;
  try {
    response = await fetch(`${API}${path}`, {
      ...options,
      headers: {
        ...(options.body ? { 'content-type': 'application/json' } : {}),
        ...(key ? { 'x-admin-key': key } : {}),
        ...options.headers,
      },
    });
  } catch {
    throw new Error('Phoenix API is unreachable. Confirm the local backend is running on port 8000.');
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = body.detail;
    const message = typeof detail === 'string'
      ? detail
      : detail?.verification || detail?.status || `Request failed (${response.status})`;
    throw new Error(message);
  }
  return body;
}

function Mark({ children, className = '' }) {
  return <span className={`mark ${className}`}>{children}</span>;
}

function Empty({ title, children }) {
  return (
    <div className="empty">
      <span className="empty-mark">—</span>
      <h3>{title}</h3>
      <p>{children}</p>
    </div>
  );
}

function SeverityTag({ severity = 'high' }) {
  return <span className={`severity severity-${severityName(severity)}`}>{severityName(severity)}</span>;
}

export default function Dashboard() {
  const [adminKey, setAdminKey] = useState('');
  const [keyDraft, setKeyDraft] = useState('');
  const [authenticated, setAuthenticated] = useState(false);
  const [activeSection, setActiveSection] = useState('Overview');
  const [projects, setProjects] = useState([]);
  const [projectStates, setProjectStates] = useState({});
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [showProjectForm, setShowProjectForm] = useState(false);
  const [projectName, setProjectName] = useState('');
  const [targetPath, setTargetPath] = useState('');
  const [allowGemini, setAllowGemini] = useState(false);

  const refresh = useCallback(async () => {
    if (!adminKey) return;
    setLoading(true);
    try {
      const [nextProjects, nextHealth] = await Promise.all([
        request('/projects', adminKey),
        request('/health', ''),
      ]);
      const pairs = await Promise.all(nextProjects.map(async (project) => {
        try {
          return [project.id, await request(`/projects/${encodeURIComponent(project.id)}/state`, adminKey)];
        } catch (stateError) {
          return [project.id, { error: stateError.message, events: [], findings: [], timeline: [] }];
        }
      }));
      setProjects(nextProjects);
      setProjectStates(Object.fromEntries(pairs));
      setHealth(nextHealth);
      setAuthenticated(true);
      setError('');
    } catch (loadError) {
      setError(loadError.message);
      setAuthenticated(false);
    } finally {
      setLoading(false);
    }
  }, [adminKey]);

  useEffect(() => {
    if (!adminKey) return undefined;
    refresh();
    const timer = window.setInterval(refresh, 12000);
    return () => window.clearInterval(timer);
  }, [adminKey, refresh]);

  const findings = useMemo(() => projects.flatMap((project) => (
    (projectStates[project.id]?.findings || []).map((finding) => ({
      ...finding, project_id: project.id, project_name: project.name,
    }))
  )), [projects, projectStates]);
  const events = useMemo(() => projects.flatMap((project) => (
    (projectStates[project.id]?.events || []).map((event) => ({
      ...event, project_id: project.id, project_name: project.name,
    }))
  )), [projects, projectStates]);
  const timeline = useMemo(() => projects.flatMap((project) => (
    (projectStates[project.id]?.timeline || []).map((entry) => ({
      ...entry, project_id: project.id, project_name: project.name,
    }))
  )).sort((a, b) => b.ts - a.ts), [projects, projectStates]);
  const openRepairs = findings.filter((finding) => finding.status === 'awaiting_approval');
  const openFindings = findings.filter((finding) => !CLOSED.has(finding.status));
  const severityTotals = Object.fromEntries(SEVERITIES.map((severity) => [
    severity,
    findings.filter((finding) => severityName(finding.severity) === severity).length,
  ]));
  const stateErrors = projects.filter((project) => projectStates[project.id]?.error);
  const latestScan = timeline.find((entry) => /scan/i.test(entry.message));

  const act = async (label, path, method = 'POST', payload) => {
    setBusy(label);
    setError('');
    setNotice('');
    try {
      await request(path, adminKey, {
        method,
        ...(payload ? { body: JSON.stringify(payload) } : {}),
      });
      setNotice(label);
      await refresh();
      return true;
    } catch (actionError) {
      setError(actionError.message);
      return false;
    } finally {
      setBusy('');
    }
  };

  const unlock = async (event) => {
    event.preventDefault();
    setAdminKey(keyDraft);
    setError('');
    setLoading(true);
  };

  const addProject = async (event) => {
    event.preventDefault();
    const created = await act('Local target registered.', '/projects', 'POST', {
      name: projectName,
      target_path: targetPath,
      allow_gemini: allowGemini,
    });
    if (created) {
      setProjectName('');
      setTargetPath('');
      setAllowGemini(false);
      setShowProjectForm(false);
    }
  };

  const filteredFindings = findings.filter((finding) => {
    const matchesSeverity = filter === 'all' || severityName(finding.severity) === filter;
    const needle = search.trim().toLowerCase();
    const matchesSearch = !needle || [
      finding.message, finding.file, finding.category, finding.project_name,
    ].some((value) => String(value || '').toLowerCase().includes(needle));
    return matchesSeverity && matchesSearch;
  });

  if (!authenticated) {
    return (
      <main className="gate">
        <div className="gate-panel">
          <div className="brand-lockup">
            <Mark>P</Mark>
            <div><strong>PHOENIX</strong><span>LOCAL SECURITY PLATFORM</span></div>
          </div>
          <div className="gate-copy">
            <p className="eyebrow">LOCAL CONTROL PLANE</p>
            <h1>Clarity for your<br /><em>security posture.</em></h1>
            <p>Connect to the Phoenix backend running on this machine. Your admin key stays in this browser session.</p>
          </div>
          <form onSubmit={unlock} className="key-form">
            <label htmlFor="admin-key">Phoenix admin key</label>
            <input
              id="admin-key"
              type="password"
              autoComplete="current-password"
              value={keyDraft}
              onChange={(event) => setKeyDraft(event.target.value)}
              placeholder="Enter your local admin key"
              required
            />
            <button className="button button-primary" disabled={loading}>
              {loading ? 'Connecting…' : 'Connect to Phoenix'} <span aria-hidden="true">→</span>
            </button>
            {error && <p className="inline-error" role="alert">{error}</p>}
          </form>
          <div className="gate-foot"><span>API · localhost:8000</span><span>Dashboard · localhost:3001</span></div>
        </div>
      </main>
    );
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <Mark>P</Mark>
          <div><strong>PHOENIX</strong><span>SECURITY PLATFORM</span></div>
        </div>
        <div className="workspace-label">WORKSPACE <span>LOCAL</span></div>
        <nav className="navigation" aria-label="Main navigation">
          {SECTIONS.map(([label, icon]) => (
            <button
              key={label}
              className={`nav-item ${activeSection === label ? 'selected' : ''}`}
              onClick={() => setActiveSection(label)}
              aria-current={activeSection === label ? 'page' : undefined}
            >
              <span className={`nav-symbol symbol-${icon}`} aria-hidden="true" />
              <span>{label}</span>
              {label === 'AI repair' && openRepairs.length > 0 && <span className="nav-count">{openRepairs.length}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="connection-row">
            <span className={`pulse ${health?.status === 'ok' ? 'online' : ''}`} />
            <span>{health?.status === 'ok' ? 'Backend connected' : 'Checking backend'}</span>
          </div>
          <p>PHOENIX LOCAL<br />CONTROL PLANE</p>
          <button className="quiet-button" onClick={() => {
            setAdminKey('');
            setKeyDraft('');
            setAuthenticated(false);
            setProjectStates({});
          }}>Lock dashboard</button>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">PHOENIX <span>/</span> {activeSection.toUpperCase()}</p>
            <h1>{activeSection}</h1>
          </div>
          <div className="topbar-meta">
            <span className={`status-chip ${health?.status === 'ok' ? 'is-good' : 'is-muted'}`}>
              <i /> {health?.status === 'ok' ? 'All systems operational' : 'Backend status unknown'}
            </span>
            <span className="local-badge">LOCAL</span>
          </div>
        </header>

        <main className="content">
          {error && <div className="banner banner-error" role="alert"><span>!</span>{error}<button onClick={() => setError('')} aria-label="Dismiss error">×</button></div>}
          {notice && <div className="banner banner-success" role="status"><span>✓</span>{notice}<button onClick={() => setNotice('')} aria-label="Dismiss message">×</button></div>}
          {loading && <div className="refresh-line"><span /> Syncing current backend data</div>}

          {activeSection === 'Overview' && (
            <section>
              <div className="section-intro">
                <div><p className="eyebrow">SECURITY OVERVIEW</p><h2>Good security starts with a clear picture.</h2></div>
                <span className="updated-label">Live local data · refreshes every 12 sec</span>
              </div>
              <div className="metric-grid">
                <article className="metric-card"><span>MONITORED PROJECTS</span><strong>{projects.length}</strong><small>{projects.filter((project) => project.available).length} source directories available</small></article>
                <article className="metric-card"><span>OPEN FINDINGS</span><strong>{openFindings.length}</strong><small>Across registered projects</small></article>
                <article className="metric-card"><span>REPAIRS AWAITING REVIEW</span><strong>{openRepairs.length}</strong><small>Human approval required</small></article>
                <article className="metric-card"><span>RECENT SOURCE SCAN</span><strong className="metric-date">{latestScan ? dateTime(latestScan.ts) : '—'}</strong><small>{latestScan?.project_name || 'No scans recorded yet'}</small></article>
              </div>
              <div className="overview-grid">
                <section className="panel severity-panel">
                  <div className="panel-heading"><div><p className="eyebrow">FINDINGS BY SEVERITY</p><h3>Current exposure</h3></div><span className="panel-total">{findings.length} total</span></div>
                  {findings.length === 0 ? <Empty title="No findings recorded">Run a source scan to populate this view with verified backend results.</Empty> : (
                    <div className="severity-chart">
                      {SEVERITIES.map((severity) => {
                        const count = severityTotals[severity];
                        const width = findings.length ? (count / Math.max(...Object.values(severityTotals), 1)) * 100 : 0;
                        return <div className="severity-row" key={severity}><div><SeverityTag severity={severity} /><strong>{count}</strong></div><span className="bar-track"><i className={`bar-${severity}`} style={{ width: `${width}%` }} /></span></div>;
                      })}
                    </div>
                  )}
                  <div className="panel-footnote">Severity reflects the configured Semgrep rule classification.</div>
                </section>
                <section className="panel activity-panel">
                  <div className="panel-heading"><div><p className="eyebrow">AUDIT TRAIL</p><h3>Recent activity</h3></div><button className="text-button" onClick={() => setActiveSection('Monitoring')}>View all <span>→</span></button></div>
                  {timeline.length === 0 ? <Empty title="Nothing here yet">Scan history and approval activity will appear here.</Empty> : (
                    <div className="activity-list">
                      {timeline.slice(0, 6).map((entry) => <div className="activity-item" key={`${entry.project_id}-${entry.id}`}><span className="activity-dot" /><div><p>{entry.message}</p><small>{entry.project_name} <span>·</span> {dateTime(entry.ts)}</small></div></div>)}
                    </div>
                  )}
                </section>
              </div>
              <div className="system-strip">
                <div><span className={`system-led ${health?.status === 'ok' ? 'led-green' : ''}`} /><span><b>Backend</b><small>{health?.status === 'ok' ? 'Connected · localhost:8000' : 'Connection not confirmed'}</small></span></div>
                <div><span className={`system-led ${health?.semgrep_installed ? 'led-green' : 'led-red'}`} /><span><b>Semgrep</b><small>{health?.semgrep_installed ? 'Scanner available' : 'Scanner not found'}</small></span></div>
                <div><span className={`system-led ${health?.gemini_configured ? 'led-green' : ''}`} /><span><b>Gemini</b><small>{health?.gemini_configured ? 'Repair proposals enabled' : 'API key not configured'}</small></span></div>
                <div><span className={`system-led ${health?.docker_available ? 'led-green' : 'led-red'}`} /><span><b>Verification</b><small>{health?.docker_available ? 'Docker runtime available' : 'Docker runtime unavailable'}</small></span></div>
              </div>
              {stateErrors.length > 0 && <p className="muted-note">{stateErrors.length} project state endpoint(s) are unavailable. Open Projects for details.</p>}
            </section>
          )}

          {activeSection === 'Projects' && (
            <section>
              <div className="section-intro section-intro-actions">
                <div><p className="eyebrow">LOCAL SOURCE TARGETS</p><h2>Projects</h2><p>Register source directories to run the configured static analysis rules.</p></div>
                <button className="button button-primary" onClick={() => setShowProjectForm(!showProjectForm)}>{showProjectForm ? 'Cancel' : '+ Add local target'}</button>
              </div>
              {showProjectForm && <form className="panel project-form" onSubmit={addProject}>
                <div className="panel-heading"><div><p className="eyebrow">NEW PROJECT</p><h3>Connect a local source checkout</h3></div></div>
                <div className="form-grid">
                  <label>Project name<input value={projectName} onChange={(event) => setProjectName(event.target.value)} maxLength={80} placeholder="e.g. Customer portal" required /></label>
                  <label>Local directory path<input value={targetPath} onChange={(event) => setTargetPath(event.target.value)} placeholder="/absolute/path/to/application" required /></label>
                </div>
                <label className="consent-check"><input type="checkbox" checked={allowGemini} onChange={(event) => setAllowGemini(event.target.checked)} /><span><b>Enable Gemini repair proposals for this project</b><small>Matching function snippets may be sent to the configured Gemini API. Leave off to keep source code local.</small></span></label>
                <p className="form-hint">Paths must be beneath PHOENIX_TARGET_ROOT and contain <code>lib/</code> and <code>package.json</code>. Phoenix scans local source only; remote hosts are not probed.</p>
                <button className="button button-primary" disabled={Boolean(busy)}>{busy || 'Register project'}</button>
              </form>}
              <div className="project-list">
                {projects.length === 0 ? <div className="panel"><Empty title="No projects connected">Register a local source directory to begin.</Empty></div> : projects.map((project) => {
                  const lastScan = (projectStates[project.id]?.timeline || []).find((entry) => /scan/i.test(entry.message));
                  return (
                    <article className="panel project-card" key={project.id}>
                      <div className="project-mark">P</div>
                      <div className="project-main"><div className="project-title"><h3>{project.name}</h3><span className={`project-status ${project.available ? 'available' : 'unavailable'}`}><i />{project.available ? 'Available' : 'Unavailable'}</span></div><p className="project-path"><span>LOCAL SOURCE</span>{project.target_name}</p><div className="project-meta"><span>{project.finding_count} findings</span><span>{project.event_count} monitoring events</span><span>{lastScan ? `Last scan ${dateTime(lastScan.ts)}` : 'No scans yet'}</span><button className="text-button" disabled={Boolean(busy)} onClick={() => act(project.gemini_enabled ? 'Gemini repair disabled for this project.' : 'Gemini repair enabled; matching source snippets may be sent to Gemini.', `/projects/${encodeURIComponent(project.id)}/gemini`, 'POST', { allow_gemini: !project.gemini_enabled })}>{project.gemini_enabled ? 'Disable Gemini' : 'Enable Gemini'}</button><span>Added {dateTime(project.created_at)}</span></div>{projectStates[project.id]?.error && <p className="inline-error">{projectStates[project.id].error}</p>}</div>
                      <button className="button button-outline" disabled={!project.available || Boolean(busy)} onClick={() => act('Source scan queued.', `/projects/${encodeURIComponent(project.id)}/scan`)}>{busy === 'Source scan queued.' ? 'Queued…' : 'Scan source'} <span>→</span></button>
                    </article>
                  );
                })}
              </div>
            </section>
          )}

          {activeSection === 'Security findings' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">DETECTION RESULTS</p><h2>Security findings</h2><p>Findings reported by the configured Semgrep rules and monitoring receiver.</p></div><span className="result-count">{filteredFindings.length} shown <span>/</span> {findings.length}</span></div>
              <div className="filter-bar">
                <label className="search-field"><span aria-hidden="true">⌕</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search finding, file, project…" /></label>
                <label className="filter-select"><span>SEVERITY</span><select value={filter} onChange={(event) => setFilter(event.target.value)}><option value="all">All severities</option>{SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity[0].toUpperCase() + severity.slice(1)}</option>)}</select></label>
              </div>
              {filteredFindings.length === 0 ? <div className="panel"><Empty title={findings.length ? 'No matching findings' : 'No findings yet'}>{findings.length ? 'Change the search or severity filter.' : 'Run a source scan to see detected issues here.'}</Empty></div> : (
                <div className="finding-list">{filteredFindings.map((finding) => <article className="panel finding-row" key={`${finding.project_id}-${finding.id}`}><div className="finding-severity"><SeverityTag severity={finding.severity} /></div><div className="finding-info"><div className="finding-title"><h3>{finding.message}</h3><span className={`state-pill state-${finding.status}`}>{statusName(finding.status)}</span></div><p><code>{finding.file}:{finding.line}</code><span>·</span>{finding.category}<span>·</span>{finding.project_name}</p><small>Detected {dateTime(finding.ts)}</small></div><button className="row-arrow" onClick={() => setActiveSection('AI repair')} aria-label="Review repair proposal">→</button></article>)}</div>
              )}
            </section>
          )}

          {activeSection === 'AI repair' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">HUMAN-IN-THE-LOOP</p><h2>AI repair proposals</h2><p>Every proposal is validated and isolated-tested before approval is available.</p></div><span className="result-count">{openRepairs.length} awaiting review</span></div>
              {findings.filter((finding) => finding.diff || finding.patched || finding.status === 'repairing').length === 0 ? <div className="panel"><Empty title="No repair proposals">A repair proposal appears after a matching finding passes the generation and verification gates.</Empty></div> : (
                <div className="repair-list">{findings.filter((finding) => finding.diff || finding.patched || finding.status === 'repairing').map((finding) => (
                  <article className="panel repair-card" key={`${finding.project_id}-${finding.id}`}>
                    <div className="repair-header"><div><p className="eyebrow">{finding.project_name} <span>/</span> FINDING {finding.id}</p><h3>{finding.message}</h3><p className="repair-location"><code>{finding.file}:{finding.line}</code></p></div><span className={`state-pill state-${finding.status}`}>{statusName(finding.status)}</span></div>
                    {finding.diff ? <div className="diff-view" aria-label="Proposed code diff">{finding.diff.split('\n').filter((line) => line.length > 0).map((line, index) => <div className={`diff-line ${line.startsWith('+') && !line.startsWith('+++') ? 'diff-add' : line.startsWith('-') && !line.startsWith('---') ? 'diff-remove' : ''}`} key={`${index}-${line}`}>{line}</div>)}</div> : <div className="proposal-pending">Proposal generation or verification is in progress.</div>}
                    <details className="source-details"><summary>Original and proposed source</summary><div className="source-columns"><div><span>ORIGINAL</span><pre>{finding.original || 'Not available'}</pre></div><div><span>PROPOSED</span><pre>{finding.patched || 'Not available'}</pre></div></div></details>
                    {finding.logs && <details className="source-details"><summary>Isolated verification report</summary><pre className="verification-log">{finding.logs}</pre></details>}
                    {finding.decision_by && <p className="decision-note">{finding.status === 'rejected' ? 'Rejected' : 'Approved'} by {finding.decision_by} · {dateTime(finding.decision_at)}</p>}
                    {finding.status === 'awaiting_approval' && <div className="repair-actions"><p>Verified in isolation · awaiting your decision</p><div><button className="button button-outline" disabled={Boolean(busy)} onClick={() => act('Proposal rejected.', `/projects/${encodeURIComponent(finding.project_id)}/findings/${finding.id}/reject`)}>Reject</button><button className="button button-primary" disabled={Boolean(busy)} onClick={() => act('Approval submitted. The backend will apply and re-verify the patch.', `/projects/${encodeURIComponent(finding.project_id)}/findings/${finding.id}/approve`)}>Approve & apply</button></div></div>}
                  </article>
                ))}</div>
              )}
            </section>
          )}

          {activeSection === 'Verification' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">ISOLATED TEST RUNS</p><h2>Verification history</h2><p>Docker-isolated tests, security regressions, and Semgrep results from the backend.</p></div><span className="local-badge">NETWORK DISABLED</span></div>
              {findings.filter((finding) => finding.logs || (finding.application_status && finding.application_status !== 'not_requested')).length === 0 ? <div className="panel"><Empty title="No verification history">Verification reports appear when a repair proposal is tested.</Empty></div> : (
                <div className="verification-list">{findings.filter((finding) => finding.logs || (finding.application_status && finding.application_status !== 'not_requested')).map((finding) => <article className="panel verification-card" key={`${finding.project_id}-${finding.id}`}><div className="verification-top"><div><p className="eyebrow">{finding.project_name} <span>/</span> {dateTime(finding.ts)}</p><h3>{finding.message}</h3><code>{finding.file}:{finding.line}</code></div><span className={`state-pill state-${finding.application_status || finding.status}`}>{statusName(finding.application_status || finding.status)}</span></div><div className="verification-summary">{finding.logs ? <pre>{finding.logs}</pre> : <p>Verification has not produced a report yet.</p>}</div><div className="verification-bottom"><span>Tests · isolated container</span><span>Rescan · Semgrep</span><button className="text-button" disabled={Boolean(busy)} onClick={() => act('Retest completed.', `/projects/${encodeURIComponent(finding.project_id)}/findings/${finding.id}/retest`)}>Re-run verification →</button></div></article>)}</div>
              )}
            </section>
          )}

          {activeSection === 'Monitoring' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">APPLICATION TELEMETRY</p><h2>Monitoring</h2><p>Authenticated events received from registered Phoenix agents.</p></div><span className="result-count">{events.length} recent events</span></div>
              <div className="panel monitoring-panel">
                <div className="panel-heading"><div><p className="eyebrow">EVENT STREAM</p><h3>Recent application activity</h3></div></div>
                {events.length === 0 ? <Empty title="No monitoring events">Connect an application agent to this local API to see events.</Empty> : <div className="table-scroll"><table><thead><tr><th>TIME</th><th>PROJECT</th><th>EVENT</th><th>HTTP</th><th>RULE</th></tr></thead><tbody>{events.sort((a, b) => b.ts - a.ts).slice(0, 50).map((event) => <tr key={`${event.project_id}-${event.id}`}><td>{dateTime(event.ts)}</td><td>{event.project_name}</td><td>{event.type}{event.username ? <small>{event.username}</small> : null}</td><td>{event.status}</td><td>{event.rule ? <span className="event-rule">{event.rule}</span> : <span className="muted-cell">—</span>}</td></tr>)}</tbody></table></div>}
              </div>
              <div className="panel monitoring-panel timeline-panel"><div className="panel-heading"><div><p className="eyebrow">AUDIT HISTORY</p><h3>System activity</h3></div></div>{timeline.length === 0 ? <Empty title="No audit entries">Scan and approval activity will be recorded here.</Empty> : <div className="activity-list">{timeline.slice(0, 30).map((entry) => <div className="activity-item" key={`${entry.project_id}-${entry.id}`}><span className="activity-dot" /><div><p>{entry.message}</p><small>{entry.project_name} <span>·</span> {dateTime(entry.ts)}</small></div></div>)}</div>}</div>
            </section>
          )}

          {activeSection === 'Settings' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">LOCAL CONFIGURATION</p><h2>Settings & system status</h2><p>Configuration is read by the backend. Secret values are never returned to the browser.</p></div></div>
              <div className="settings-grid">
                <div className="panel settings-panel"><p className="eyebrow">SERVICE HEALTH</p><h3>Phoenix backend</h3><div className="setting-row"><span>API endpoint</span><b>http://localhost:8000</b></div><div className="setting-row"><span>Health</span><b className={health?.status === 'ok' ? 'value-good' : 'value-muted'}>{health?.status === 'ok' ? 'Connected' : 'Unknown'}</b></div><div className="setting-row"><span>Scanner</span><b className={health?.semgrep_installed ? 'value-good' : 'value-bad'}>{health?.semgrep_installed ? 'Semgrep available' : 'Semgrep missing'}</b></div><div className="setting-row"><span>Dashboard origin</span><b>http://localhost:3001</b></div></div>
                <div className="panel settings-panel"><p className="eyebrow">REPAIR PIPELINE</p><h3>Integrations</h3><div className="setting-row"><span>Gemini API key</span><b className={health?.gemini_configured ? 'value-good' : 'value-muted'}>{health?.gemini_configured ? 'Configured · value hidden' : 'Not configured'}</b></div><div className="setting-row"><span>Verification runtime</span><b className={health?.docker_available ? 'value-good' : 'value-muted'}>{health?.docker_available ? 'Docker available' : 'Docker unavailable'}</b></div><div className="setting-row"><span>Approval policy</span><b>Human approval required</b></div><div className="setting-row"><span>Execution isolation</span><b>Network-disabled container</b></div></div>
                <div className="panel settings-panel"><p className="eyebrow">APPLICATION PREFERENCES</p><h3>Dashboard</h3><div className="setting-row"><span>Appearance</span><b>Dark · default</b></div><div className="setting-row"><span>Refresh cadence</span><b>12 seconds</b></div><div className="setting-row"><span>Credential storage</span><b>Memory only</b></div><div className="setting-row"><span>Database</span><b>Local SQLite</b></div></div>
              </div>
              <p className="settings-footnote">Update backend configuration in <code>phoenix/.env</code>, then restart the local services. Phoenix does not expose secret values through its health endpoint.</p>
            </section>
          )}
        </main>
        <footer className="footer"><span>PHOENIX · LOCAL SECURITY PLATFORM</span><span>{projects.length} PROJECT{projects.length === 1 ? '' : 'S'} <i /> API :8000</span></footer>
      </div>
    </div>
  );
}
