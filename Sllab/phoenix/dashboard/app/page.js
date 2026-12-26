'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';

const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const SECTIONS = [
  ['Overview', 'overview'],
  ['Projects', 'projects'],
  ['Issues', 'findings'],
  ['Fixes', 'repair'],
  ['Testing', 'verification'],
  ['Activity', 'monitoring'],
  ['Settings', 'settings'],
];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const CLOSED = new Set(['verified', 'applied', 'rejected', 'rolled_back']);
const STAGE_NAMES = {
  detection: 'Project scan',
  repair_generation: 'AI fix',
  patch_validation: 'Fix safety check',
  docker_verification: 'Safe tests',
  semgrep_rescan: 'Security rescan',
  approval: 'Your approval',
  patch_application: 'Apply fix',
};
const RESULT_NAMES = {
  passed: 'Passed',
  failed: 'Failed',
  running: 'In progress',
  queued: 'Queued',
  retrying: 'Trying again',
  skipped: 'Skipped',
  waiting: 'Waiting for your approval',
  approved: 'Approved',
  applied: 'Applied',
  verified: 'Applied and checked',
  rolled_back: 'Original restored',
};
const ERROR_COPY = {
  'Invalid admin key': 'That admin key did not work. Check it and try again.',
  'Choose an existing local target directory': 'Choose an existing folder on this computer.',
  'Target must be a local directory beneath PHOENIX_TARGET_ROOT': 'Choose a folder inside the allowed local project folder.',
  'Target must be a local directory': 'Choose a folder on this computer.',
  'Local source target must contain lib/ and package.json': 'This folder needs a lib folder and a package.json file.',
  'Configured local target is unavailable': 'Phoenix cannot find this project folder. Check its path.',
  'Configured target is outside the approved local target root': 'This project folder is outside the allowed local folder.',
};

const dateTime = (value) => value
  ? new Date(value * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
  : '—';
const statusName = (value = '') => ({
  detected: 'Issue found',
  repairing: 'Making a fix',
  awaiting_approval: 'Waiting for your approval',
  failed: 'Needs attention',
  rolled_back: 'Original restored',
  verified: 'Applied and checked',
  applied: 'Applied',
  rejected: 'Fix declined',
  not_requested: 'Not requested',
  confirmed: 'Confirmed issue',
  potential: 'Possible issue',
  false_positive: 'Not likely a real issue',
  unverified: 'Could not verify',
  repair_proposed: 'Fix waiting for your approval',
  verification_failed: 'Fix failed testing',
  verified_fixed: 'Fix approved and applied',
}[value] || value.replaceAll('_', ' '));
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
    throw new Error('Can’t reach Phoenix. Check that the local backend is running on port 8000.');
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = body.detail;
    const rawMessage = typeof detail === 'string'
      ? detail
      : detail?.message || detail?.summary || `Phoenix could not complete that action (HTTP ${response.status}).`;
    throw new Error(ERROR_COPY[rawMessage] || rawMessage);
  }
  return body;
}

function BrandLogo() {
    return (
      <div className="brand-lockup">
        <img src="/phoenix-logo.png" alt="" aria-hidden="true" onError={(event) => {
          event.currentTarget.style.display = 'none';
        }} />
        <div><strong>PHOENIX</strong><span>LOCAL SECURITY</span></div>
      </div>
    );
}

function NavIcon({ name }) {
    const drawings = {
      overview: <><rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" /><rect x="3" y="14" width="7" height="7" /><rect x="14" y="14" width="7" height="7" /></>,
      projects: <><path d="M3 7h7l2 2h9v10H3z" /><path d="M3 7V5h7l2 2" /></>,
      findings: <><path d="M12 3 4 6v5c0 5 3.5 8.5 8 10 4.5-1.5 8-5 8-10V6z" /><path d="M12 8v5M12 16h.01" /></>,
      repair: <><path d="M14 6a5 5 0 0 0-6 6L3 17l4 4 5-5a5 5 0 0 0 6-6l-3 3-4-4z" /></>,
      verification: <><path d="M5 3h14v18H5z" /><path d="m8 12 3 3 5-6" /></>,
      monitoring: <><path d="M3 12h4l2-6 4 12 2-6h6" /></>,
      settings: <><circle cx="12" cy="12" r="3" /><path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.7 1l-.3 1.8h-2.8l-.3-1.8a8 8 0 0 1-1.7-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.7-1l.3-1.8h2.8l.3 1.8a8 8 0 0 1 1.7 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 2Z" /></>,
    };
    return (
      <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
        {drawings[name]}
      </svg>
    );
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
  const attempts = useMemo(() => projects.flatMap((project) => {
    const projectFindings = new Map(
      (projectStates[project.id]?.findings || []).map((finding) => [finding.id, finding]),
    );
    return (projectStates[project.id]?.attempts || []).map((attempt) => ({
      ...attempt,
      project_id: project.id,
      project_name: project.name,
      issue: projectFindings.get(attempt.finding_id)?.message
        || (attempt.stage === 'detection' ? 'Project scan' : 'Project check'),
      proposal_available: Boolean(projectFindings.get(attempt.finding_id)?.patched),
    }));
  }).sort((a, b) => b.ts - a.ts), [projects, projectStates]);
  const latestRepairAttempts = useMemo(() => {
    const latest = new Map();
    for (const attempt of attempts) {
      if (
        attempt.finding_id
        && ['repair_generation', 'patch_validation'].includes(attempt.stage)
        && !latest.has(attempt.finding_id)
      ) {
        latest.set(attempt.finding_id, attempt);
      }
    }
    return latest;
  }, [attempts]);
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

  const retryAttempt = (attempt) => {
    if (attempt.stage === 'detection') {
      return act(
        'Scan started.',
        `/projects/${encodeURIComponent(attempt.project_id)}/scan`,
      );
    }
    if (['repair_generation', 'patch_validation'].includes(attempt.stage)) {
      return act(
        'Phoenix is trying another fix.',
        `/projects/${encodeURIComponent(attempt.project_id)}/findings/${attempt.finding_id}/repair`,
      );
    }
    return act(
      'Tests started again.',
      `/projects/${encodeURIComponent(attempt.project_id)}/findings/${attempt.finding_id}/retest`,
    );
  };

  if (!authenticated) {
    return (
      <main className="gate">
        <div className="gate-panel">
          <BrandLogo />
          <div className="gate-copy">
            <p className="eyebrow">LOCAL SECURITY</p>
            <h1>A clear view of your app’s<br /><em>security issues.</em></h1>
            <p>Connect to Phoenix on this computer. Your admin key stays in this browser session.</p>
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
        <BrandLogo />
        <div className="workspace-label">WORKSPACE <span>LOCAL</span></div>
        <nav className="navigation" aria-label="Main navigation">
          {SECTIONS.map(([label, icon]) => (
            <button
              key={label}
              className={`nav-item ${activeSection === label ? 'selected' : ''}`}
              onClick={() => setActiveSection(label)}
              aria-current={activeSection === label ? 'page' : undefined}
            >
              <span className="nav-symbol"><NavIcon name={icon} /></span>
              <span>{label}</span>
              {label === 'Fixes' && openRepairs.length > 0 && <span className="nav-count">{openRepairs.length}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="connection-row">
            <span className={`pulse ${health?.status === 'ok' ? 'online' : ''}`} />
            <span>{health?.status === 'ok' ? 'Phoenix is connected' : 'Checking connection'}</span>
          </div>
          <p>PHOENIX<br />ON THIS COMPUTER</p>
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
              <i /> {health?.status === 'ok' ? 'Everything is running' : 'Status not checked'}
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
                <div><p className="eyebrow">YOUR PROJECTS</p><h2>A clear picture of what needs attention.</h2></div>
                <span className="updated-label">Updates every 12 seconds</span>
              </div>
              <div className="metric-grid">
                <article className="metric-card"><span>PROJECTS</span><strong>{projects.length}</strong><small>{projects.filter((project) => project.available).length} local folders ready</small></article>
                <article className="metric-card"><span>OPEN ISSUES</span><strong>{openFindings.length}</strong><small>Issues that still need attention</small></article>
                <article className="metric-card"><span>FIXES FOR REVIEW</span><strong>{openRepairs.length}</strong><small>Nothing changes without your approval</small></article>
                <article className="metric-card"><span>LAST SCAN</span><strong className="metric-date">{latestScan ? dateTime(latestScan.ts) : '—'}</strong><small>{latestScan?.project_name || 'No scans yet'}</small></article>
              </div>
              <div className="overview-grid">
                <section className="panel severity-panel">
                  <div className="panel-heading"><div><p className="eyebrow">ISSUES BY PRIORITY</p><h3>What needs attention</h3></div><span className="panel-total">{findings.length} total</span></div>
                  {findings.length === 0 ? <Empty title="No issues found">Scan a project to see real results here.</Empty> : (
                    <div className="severity-chart">
                      {SEVERITIES.map((severity) => {
                        const count = severityTotals[severity];
                        const width = findings.length ? (count / Math.max(...Object.values(severityTotals), 1)) * 100 : 0;
                        return <div className="severity-row" key={severity}><div><SeverityTag severity={severity} /><strong>{count}</strong></div><span className="bar-track"><i className={`bar-${severity}`} style={{ width: `${width}%` }} /></span></div>;
                      })}
                    </div>
                  )}
                  <div className="panel-footnote">Priority comes from the scanner’s rule for each issue.</div>
                </section>
                <section className="panel activity-panel">
                  <div className="panel-heading"><div><p className="eyebrow">RECENT ACTIVITY</p><h3>What’s been happening</h3></div><button className="text-button" onClick={() => setActiveSection('Activity')}>See all <span>→</span></button></div>
                  {timeline.length === 0 ? <Empty title="No activity yet">Scans, suggested fixes, and your decisions will show up here.</Empty> : (
                    <div className="activity-list">
                      {timeline.slice(0, 6).map((entry) => <div className="activity-item" key={`${entry.project_id}-${entry.id}`}><span className="activity-dot" /><div><p>{entry.message}</p><small>{entry.project_name} <span>·</span> {dateTime(entry.ts)}</small></div></div>)}
                    </div>
                  )}
                </section>
              </div>
              <div className="system-strip">
                <div><span className={`system-led ${health?.status === 'ok' ? 'led-green' : ''}`} /><span><b>Backend</b><small>{health?.status === 'ok' ? 'Connected · localhost:8000' : 'Connection not confirmed'}</small></span></div>
                <div><span className={`system-led ${health?.semgrep_installed ? 'led-green' : 'led-red'}`} /><span><b>Source scanner</b><small>{health?.semgrep_installed ? 'Ready' : 'Not available'}</small></span></div>
                <div><span className={`system-led ${health?.gemini_configured ? 'led-green' : ''}`} /><span><b>Gemini</b><small>{health?.gemini_configured ? 'API key is set' : 'Not set up'}</small></span></div>
                <div><span className={`system-led ${health?.docker_available ? 'led-green' : 'led-red'}`} /><span><b>Safe tests</b><small>{health?.docker_available ? 'Ready' : 'Docker is not available'}</small></span></div>
              </div>
              {stateErrors.length > 0 && <p className="muted-note">{stateErrors.length} project state endpoint(s) are unavailable. Open Projects for details.</p>}
            </section>
          )}

          {activeSection === 'Projects' && (
            <section>
              <div className="section-intro section-intro-actions">
                <div><p className="eyebrow">LOCAL PROJECTS</p><h2>Projects</h2><p>Add app folders on this computer for Phoenix to check.</p></div>
                <button className="button button-primary" onClick={() => setShowProjectForm(!showProjectForm)}>{showProjectForm ? 'Cancel' : '+ Add project'}</button>
              </div>
              {showProjectForm && <form className="panel project-form" onSubmit={addProject}>
                <div className="panel-heading"><div><p className="eyebrow">NEW PROJECT</p><h3>Choose an app folder</h3></div></div>
                <div className="form-grid">
                  <label>Project name<input value={projectName} onChange={(event) => setProjectName(event.target.value)} maxLength={80} placeholder="For example, Customer portal" required /></label>
                  <label>Folder path<input value={targetPath} onChange={(event) => setTargetPath(event.target.value)} placeholder="/path/to/your/app" required /></label>
                </div>
                <label className="consent-check"><input type="checkbox" checked={allowGemini} onChange={(event) => setAllowGemini(event.target.checked)} /><span><b>Allow Gemini to suggest fixes</b><small>Only the matching function and issue details are sent to Gemini. Leave this off to keep source code on this computer.</small></span></label>
                <p className="form-hint">The folder must be under PHOENIX_TARGET_ROOT and contain <code>lib/</code> and <code>package.json</code>. Phoenix checks local files only. It does not scan websites.</p>
                <button className="button button-primary" disabled={Boolean(busy)}>{busy || 'Add project'}</button>
              </form>}
              <div className="project-list">
                {projects.length === 0 ? <div className="panel"><Empty title="No projects connected">Register a local source directory to begin.</Empty></div> : projects.map((project) => {
                  const lastScan = (projectStates[project.id]?.timeline || []).find((entry) => /scan/i.test(entry.message));
                  return (
                    <article className="panel project-card" key={project.id}>
                      <div className="project-mark" aria-hidden="true"><NavIcon name="projects" /></div>
                      <div className="project-main"><div className="project-title"><h3>{project.name}</h3><span className={`project-status ${project.available ? 'available' : 'unavailable'}`}><i />{project.available ? 'Ready' : 'Folder not found'}</span></div><p className="project-path"><span>LOCAL FOLDER</span>{project.target_name}</p><div className="project-meta"><span>{project.finding_count} issues</span><span>{project.event_count} activity events</span><span>{lastScan ? `Last scan ${dateTime(lastScan.ts)}` : 'Not scanned yet'}</span><button className="text-button" disabled={Boolean(busy)} onClick={() => act(project.gemini_enabled ? 'Gemini turned off for this project.' : 'Gemini turned on. Matching source code may be shared with Gemini.', `/projects/${encodeURIComponent(project.id)}/gemini`, 'POST', { allow_gemini: !project.gemini_enabled })}>{project.gemini_enabled ? 'Turn Gemini off' : 'Turn Gemini on'}</button><span>Added {dateTime(project.created_at)}</span></div>{projectStates[project.id]?.error && <p className="inline-error">{projectStates[project.id].error}</p>}</div>
                      <button className="button button-outline" disabled={!project.available || Boolean(busy)} onClick={() => act('Scan started.', `/projects/${encodeURIComponent(project.id)}/scan`)}>{busy === 'Scan started.' ? 'Starting…' : 'Scan now'} <span>→</span></button>
                    </article>
                  );
                })}
              </div>
            </section>
          )}

          {activeSection === 'Issues' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">ISSUES TO REVIEW</p><h2>Security issues</h2><p>Issues found in your local projects, with the file and line that need attention.</p></div><span className="result-count">{filteredFindings.length} shown <span>/</span> {findings.length}</span></div>
              <div className="filter-bar">
                <label className="search-field"><span aria-hidden="true">⌕</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search issues, files, or projects" /></label>
                <label className="filter-select"><span>PRIORITY</span><select value={filter} onChange={(event) => setFilter(event.target.value)}><option value="all">All priorities</option>{SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity[0].toUpperCase() + severity.slice(1)}</option>)}</select></label>
              </div>
              {filteredFindings.length === 0 ? <div className="panel"><Empty title={findings.length ? 'No matching issues' : 'No issues yet'}>{findings.length ? 'Try another search or priority.' : 'Scan a project to see detected issues here.'}</Empty></div> : (
                <div className="finding-list">{filteredFindings.map((finding) => <article className="panel finding-row" key={`${finding.project_id}-${finding.id}`}><div className="finding-severity"><SeverityTag severity={finding.severity} /></div><div className="finding-info"><div className="finding-title"><h3>{finding.message}</h3><span className={`state-pill state-${finding.status}`}>{statusName(finding.finding_status || finding.status)}</span></div><p><code>{finding.file}:{finding.line}</code><span>·</span>{finding.category}<span>·</span>{finding.project_name}</p><p className="finding-meta">Confidence: {finding.confidence || 'low'} <span>·</span> {finding.evidence ? 'Evidence recorded' : 'No extra evidence recorded'}</p><small>Found {dateTime(finding.ts)}</small><details className="source-details"><summary>See why this issue matters</summary><div className="finding-details">{finding.root_cause && <p><strong>Root cause</strong><br />{finding.root_cause}</p>} {finding.evidence && <p><strong>Evidence</strong><br /><code>{finding.evidence}</code></p>} {finding.impact && <p><strong>Possible impact</strong><br />{finding.impact}</p>} {finding.security_property && <p><strong>What must be protected</strong><br />{finding.security_property}</p>} {finding.recommended_fix && <p><strong>Fix guidance</strong><br />{finding.recommended_fix}</p>}</div></details></div><button className="row-arrow" onClick={() => setActiveSection('Fixes')} aria-label="View suggested fixes">→</button></article>)}</div>
              )}
            </section>
          )}

          {activeSection === 'Fixes' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">SUGGESTED FIXES</p><h2>Fixes</h2><p>Phoenix checks each suggestion before asking you to approve it. Nothing is applied automatically.</p></div><span className="result-count">{openRepairs.length} waiting for review</span></div>
              {findings.filter((finding) => finding.diff || finding.patched || finding.status === 'repairing' || finding.repair_status === 'failed').length === 0 ? <div className="panel"><Empty title="No fixes suggested yet">A suggestion will appear here after Phoenix finds an issue and checks a possible fix.</Empty></div> : (
                <div className="repair-list">{findings.filter((finding) => finding.diff || finding.patched || finding.status === 'repairing' || finding.repair_status === 'failed').map((finding) => (
                  <article className="panel repair-card" key={`${finding.project_id}-${finding.id}`}>
                    <div className="repair-header"><div><p className="eyebrow">{finding.project_name} <span>/</span> ISSUE {finding.id}</p><h3>{finding.message}</h3><p className="repair-location"><code>{finding.file}:{finding.line}</code></p></div><span className={`state-pill state-${finding.status}`}>{statusName(finding.status)}</span></div>
                    {finding.repair_explanation && <p className="repair-explanation"><strong>Why this fix helps:</strong> {finding.repair_explanation}</p>}
                    {finding.remaining_risks && <p className="repair-risks"><strong>What to review:</strong> {finding.remaining_risks}</p>}
                    {finding.diff ? <div className="diff-view" aria-label="Suggested code change">{finding.diff.split('\n').filter((line) => line.length > 0).map((line, index) => <div className={`diff-line ${line.startsWith('+') && !line.startsWith('+++') ? 'diff-add' : line.startsWith('-') && !line.startsWith('---') ? 'diff-remove' : ''}`} key={`${index}-${line}`}>{line}</div>)}</div> : finding.status === 'repairing' ? <div className="proposal-pending">Phoenix is preparing and checking a fix.</div> : null}
                    {finding.repair_status === 'failed' && (() => {
                      const attempt = latestRepairAttempts.get(finding.id);
                      const waitingUntil = attempt?.retry_after_at;
                      const waiting = waitingUntil && waitingUntil > Date.now() / 1000;
                      const canRetry = finding.retryable && !waiting;
                      return <div className="repair-failure"><strong>{finding.error_stage === 'patch_validation' ? 'Phoenix could not safely use that fix.' : 'Phoenix could not make a fix.'}</strong><p>{finding.error_message || 'The original security issue is still open.'}</p>{canRetry ? <button className="text-button" disabled={Boolean(busy)} onClick={() => act('Phoenix is trying another fix.', `/projects/${encodeURIComponent(finding.project_id)}/findings/${finding.id}/repair`)}>Try again</button> : waiting ? <small>Try again after {dateTime(waitingUntil)}.</small> : <small>This step cannot be retried as-is.</small>}</div>;
                    })()}
                    {finding.diff && <details className="source-details"><summary>See the original and suggested code</summary><div className="source-columns"><div><span>ORIGINAL</span><pre>{finding.original || 'Not available'}</pre></div><div><span>SUGGESTED</span><pre>{finding.patched || 'Not available'}</pre></div></div></details>}
                    {finding.logs && <details className="source-details"><summary>See test results</summary><pre className="verification-log">{finding.logs}</pre></details>}
                    {finding.decision_by && <p className="decision-note">{finding.status === 'rejected' ? 'Fix declined' : 'Fix approved'} by {finding.decision_by} · {dateTime(finding.decision_at)}</p>}
                    {finding.status === 'awaiting_approval' && <div className="repair-actions"><p>Checks passed. Waiting for your approval.</p><div><button className="button button-outline" disabled={Boolean(busy)} onClick={() => act('Fix declined.', `/projects/${encodeURIComponent(finding.project_id)}/findings/${finding.id}/reject`)}>Decline fix</button><button className="button button-primary" disabled={Boolean(busy)} onClick={() => act('You approved the fix. Phoenix is applying it now.', `/projects/${encodeURIComponent(finding.project_id)}/findings/${finding.id}/approve`)}>Approve and apply</button></div></div>}
                  </article>
                ))}</div>
              )}
            </section>
          )}

          {activeSection === 'Testing' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">REPAIR AND TEST HISTORY</p><h2>Testing history</h2><p>See what happened at every step. Phoenix does not apply a fix until you approve it.</p></div><span className="result-count">{attempts.length} steps recorded</span></div>
              {attempts.length === 0 ? <div className="panel"><Empty title="No tests or repair attempts yet">Run a project scan to start a repair history. Failed attempts stay here.</Empty></div> : (
                <div className="verification-list attempt-list">{attempts.map((attempt) => {
                  const canRetry = Boolean(
                    attempt.result === 'failed'
                    && attempt.retryable
                    && (!attempt.retry_after_at || attempt.retry_after_at <= Date.now() / 1000)
                    && (
                      attempt.stage === 'detection'
                      || (
                        attempt.finding_id
                        && ['repair_generation', 'patch_validation'].includes(attempt.stage)
                      )
                      || (
                        attempt.finding_id
                        && attempt.proposal_available
                        && ['docker_verification', 'semgrep_rescan'].includes(attempt.stage)
                      )
                    ),
                  );
                  return (
                    <article className="panel verification-card attempt-card" key={`${attempt.project_id}-${attempt.id}`}>
                      <div className="attempt-date">{dateTime(attempt.ts)}</div>
                      <div className="attempt-main">
                        <div className="attempt-heading">
                          <span className="attempt-stage">{STAGE_NAMES[attempt.stage] || attempt.stage}</span>
                          <span className={`attempt-result attempt-result-${attempt.result}`}>{RESULT_NAMES[attempt.result] || attempt.result}</span>
                        </div>
                        <h3>{attempt.issue}</h3>
                        <p className="attempt-project">{attempt.project_name}</p>
                        <p className="attempt-summary">{attempt.summary}</p>
                        {attempt.result === 'failed' && <p className="retry-note">{attempt.retry_after_at && attempt.retry_after_at > Date.now() / 1000 ? `Try again after ${dateTime(attempt.retry_after_at)}.` : attempt.retryable ? 'You can try this step again.' : 'This step cannot be retried as-is.'}</p>}
                        {(attempt.details || canRetry) && <details className="attempt-details"><summary>Technical details</summary>{attempt.details && <pre>{attempt.details}</pre>}{attempt.result === 'failed' && <p>Retry available: {attempt.retryable ? 'Yes' : 'No'}.</p>}</details>}
                        {canRetry && <button className="text-button attempt-retry" disabled={Boolean(busy)} onClick={() => retryAttempt(attempt)}>
                          {attempt.stage === 'detection' ? 'Scan again' : ['repair_generation', 'patch_validation'].includes(attempt.stage) ? 'Try another fix' : 'Run tests again'}
                        </button>}
                      </div>
                    </article>
                  );
                })}</div>
              )}
            </section>
          )}

          {activeSection === 'Activity' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">PROJECT ACTIVITY</p><h2>Activity</h2><p>Recent events sent by Phoenix agents connected to your projects.</p></div><span className="result-count">{events.length} recent events</span></div>
              <div className="panel monitoring-panel">
                <div className="panel-heading"><div><p className="eyebrow">APP EVENTS</p><h3>Recent app activity</h3></div></div>
                {events.length === 0 ? <Empty title="No app activity yet">Connect a Phoenix agent to a project to see its events here.</Empty> : <div className="table-scroll"><table><thead><tr><th>TIME</th><th>PROJECT</th><th>EVENT</th><th>STATUS</th><th>RULE</th></tr></thead><tbody>{events.sort((a, b) => b.ts - a.ts).slice(0, 50).map((event) => <tr key={`${event.project_id}-${event.id}`}><td>{dateTime(event.ts)}</td><td>{event.project_name}</td><td>{event.type}{event.username ? <small>{event.username}</small> : null}</td><td>{event.status}</td><td>{event.rule ? <span className="event-rule">{event.rule}</span> : <span className="muted-cell">—</span>}</td></tr>)}</tbody></table></div>}
              </div>
              <div className="panel monitoring-panel timeline-panel"><div className="panel-heading"><div><p className="eyebrow">PHOENIX ACTIVITY</p><h3>Recent changes</h3></div></div>{timeline.length === 0 ? <Empty title="No activity yet">Scans and decisions will be recorded here.</Empty> : <div className="activity-list">{timeline.slice(0, 30).map((entry) => <div className="activity-item" key={`${entry.project_id}-${entry.id}`}><span className="activity-dot" /><div><p>{entry.message}</p><small>{entry.project_name} <span>·</span> {dateTime(entry.ts)}</small></div></div>)}</div>}</div>
            </section>
          )}

          {activeSection === 'Settings' && (
            <section>
              <div className="section-intro"><div><p className="eyebrow">LOCAL SETUP</p><h2>Settings</h2><p>Check how Phoenix is set up. Secret values are never shown here.</p></div></div>
              <div className="settings-grid">
                <div className="panel settings-panel"><p className="eyebrow">PHOENIX SERVICE</p><h3>Connection</h3><div className="setting-row"><span>Backend</span><b>http://localhost:8000</b></div><div className="setting-row"><span>Status</span><b className={health?.status === 'ok' ? 'value-good' : 'value-muted'}>{health?.status === 'ok' ? 'Connected' : 'Not confirmed'}</b></div><div className="setting-row"><span>Source scanner</span><b className={health?.semgrep_installed ? 'value-good' : 'value-bad'}>{health?.semgrep_installed ? 'Ready' : 'Not available'}</b></div><div className="setting-row"><span>Dashboard</span><b>http://localhost:3001</b></div></div>
                <div className="panel settings-panel"><p className="eyebrow">FIX SUGGESTIONS</p><h3>Gemini and safe tests</h3><div className="setting-row"><span>Gemini API key</span><b className={health?.gemini_configured ? 'value-good' : 'value-muted'}>{health?.gemini_configured ? 'Set · value hidden' : 'Not set'}</b></div><div className="setting-row"><span>Safe test environment</span><b className={health?.docker_available ? 'value-good' : 'value-muted'}>{health?.docker_available ? 'Ready' : 'Docker is not available'}</b></div><div className="setting-row"><span>Applying fixes</span><b>You must approve first</b></div><div className="setting-row"><span>Internet during tests</span><b>Turned off</b></div></div>
                <div className="panel settings-panel"><p className="eyebrow">DASHBOARD</p><h3>Preferences</h3><div className="setting-row"><span>Appearance</span><b>Dark</b></div><div className="setting-row"><span>Refresh</span><b>Every 12 seconds</b></div><div className="setting-row"><span>Admin key</span><b>Kept in browser memory</b></div><div className="setting-row"><span>Data storage</span><b>Local database</b></div></div>
              </div>
              <p className="settings-footnote">Change local backend settings, then restart Phoenix. Secret values are not sent to the dashboard.</p>
            </section>
          )}
        </main>
        <footer className="footer"><span>PHOENIX · LOCAL SECURITY</span><span>{projects.length} PROJECT{projects.length === 1 ? '' : 'S'} <i /> BACKEND :8000</span></footer>
      </div>
    </div>
  );
}
