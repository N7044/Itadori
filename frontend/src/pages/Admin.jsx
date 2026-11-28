import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import API from '../api.js';
import '../styles/admin.css';
import '../styles/auth.css';

function fmtBytes(b) {
  const n = Number(b || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function fmtTime(v) {
  if (!v) return '—';
  try {
    const d = typeof v === 'number' ? new Date(v * 1000) : new Date(v);
    return Number.isNaN(d.getTime()) ? String(v) : d.toLocaleString();
  } catch {
    return String(v);
  }
}

export default function Admin() {
  const navigate = useNavigate();
  const [tab, setTab] = useState('overview');
  const [overview, setOverview] = useState(null);
  const [usersData, setUsersData] = useState({ users: [], tokens: [], audit: [] });
  const [baseline, setBaseline] = useState([]);
  const [typeFilter, setTypeFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState(null);
  const [logModal, setLogModal] = useState(null);

  // Forms
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'user' });
  const [tokForm, setTokForm] = useState({ username: 'user', label: 'cli-token', expires_days: 30 });
  const [mintedToken, setMintedToken] = useState(null);

  const isAdmin = API.isAdmin();

  const loadAll = useCallback(async () => {
    if (!API.isAdmin()) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const [ov, ud, bl] = await Promise.all([
        API.adminOverview(),
        API.adminUsers(),
        API.get('/api/baseline').catch(() => ({ entries: [] })),
      ]);
      setOverview(ov);
      setUsersData(ud);
      setBaseline(bl.entries || []);
    } catch (err) {
      setNotice({ err: true, text: err.message });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    API.ready.then(loadAll);
    const onData = () => loadAll();
    document.addEventListener('itadori:data', onData);
    return () => document.removeEventListener('itadori:data', onData);
  }, [loadAll]);

  async function handleCreateUser(e) {
    e.preventDefault();
    setNotice(null);
    try {
      await API.adminCreateUser(newUser);
      setNotice({ err: false, text: `Created ${newUser.role} account '${newUser.username}'` });
      setNewUser({ username: '', password: '', role: 'user' });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleToggleDisable(u) {
    setNotice(null);
    try {
      await API.adminUpdateUser({ username: u.username, disabled: !u.disabled });
      setNotice({ err: false, text: `${u.username} ${!u.disabled ? 'disabled' : 'enabled'}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleToggleRole(u) {
    const nextRole = u.role === 'admin' ? 'user' : 'admin';
    setNotice(null);
    try {
      await API.adminUpdateUser({ username: u.username, role: nextRole });
      setNotice({ err: false, text: `${u.username} role set to ${nextRole}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleResetPassword(u) {
    const pw = window.prompt(`New password for '${u.username}' (min 4 chars):`);
    if (!pw) return;
    setNotice(null);
    try {
      await API.adminUpdateUser({ username: u.username, password: pw });
      setNotice({ err: false, text: `Password updated for '${u.username}'` });
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleDeleteUser(u) {
    if (!window.confirm(`Delete user '${u.username}' and all of their API tokens?`)) return;
    setNotice(null);
    try {
      await API.adminDeleteUser(u.username);
      setNotice({ err: false, text: `Deleted user '${u.username}'` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleIssueToken(e) {
    e.preventDefault();
    setNotice(null);
    setMintedToken(null);
    try {
      const res = await API.adminIssueToken(tokForm);
      setMintedToken(res);
      setNotice({ err: false, text: `Issued JWT API token '${res.label}' for ${res.username}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleRevokeToken(tokId) {
    setNotice(null);
    try {
      await API.adminRevokeToken(tokId);
      setNotice({ err: false, text: `Revoked token ${tokId}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleCleanup(target) {
    if (!window.confirm(`Purge ${target === 'uploads' ? 'all uploaded artifacts' : 'all finished job logs'}?`)) return;
    setNotice(null);
    try {
      const res = await API.adminCleanup(target);
      setNotice({ err: false, text: `Cleaned ${res.removed} item(s) from ${target}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleAbortJob(j) {
    setNotice(null);
    try {
      if (j.weapon === 'dast') await API.adminAbortScanJob(j.job_id);
      else await API.abortUiJob(j.job_id);
      setNotice({ err: false, text: `Sent abort signal to ${j.job_id}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleViewLog(jobId) {
    try {
      const res = await API.adminJobLog(jobId);
      setLogModal(res);
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  async function handleRemoveBaseline(fp) {
    try {
      await API.adminRemoveBaseline(fp);
      setNotice({ err: false, text: `Removed baseline entry ${fp}` });
      await loadAll();
    } catch (err) {
      setNotice({ err: true, text: err.message });
    }
  }

  if (!loading && !isAdmin) {
    return (
      <div className="admin-page">
        <nav className="z">
          <div className="brand" onClick={() => navigate('/')}><span className="kj">虎杖</span>ITAD<em>O</em>RI</div>
          <div className="spacer"></div>
          <Link to="/">Dashboard</Link>
          <Link className="pill" to="/scan">New Hunt 展開</Link>
          {API.user && (
            <span className="nav-session">
              <span className="role-chip">{API.user.username} · {API.user.role}</span>
              <button className="logout-btn" onClick={() => API.logout()}>Sign out</button>
            </span>
          )}
        </nav>
        <div className="admin-wrap">
          <div className="admin-panel" style={{ maxWidth: 560, margin: '60px auto', textAlign: 'center' }}>
            <div className="admin-kicker">403 · Admin Clearance Required</div>
            <h2>Access Restricted</h2>
            <p style={{ color: 'var(--muted)', margin: '12px 0 22px', lineHeight: 1.6 }}>
              Signed in as <b>{API.user?.username || 'user'}</b> ({API.user?.role || 'user'}). The Admin Console — run-type totals, job logs, user &amp; JWT management, and storage controls — requires the <b>admin</b> role.
            </p>
            <div style={{ display: 'flex', gap: 10, justifyContent: 'center' }}>
              <Link className="admin-btn primary" to="/">← Return to Dashboard</Link>
              <button className="admin-btn" onClick={() => API.logout()}>Switch Account</button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const totals = overview?.totals || {};
  const runTypes = overview?.run_types || [];
  const maxTypeCount = Math.max(1, ...runTypes.map((r) => r.count || 0));
  const recentRuns = (overview?.recent_runs || []).filter((r) => {
    if (typeFilter !== 'all' && r.type !== typeFilter) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      return String(r.run_id || '').toLowerCase().includes(q)
        || String(r.target || '').toLowerCase().includes(q)
        || String(r.type || '').toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <div className="admin-page">
      <nav className="z">
        <div className="brand" onClick={() => navigate('/')}><span className="kj">虎杖</span>ITAD<em>O</em>RI</div>
        <div className="spacer"></div>
        <Link to="/">Dashboard</Link>
        <Link className="pill" to="/scan">New Hunt 展開</Link>
        <Link className="pill" to="/report">Report ↗</Link>
        {API.user && (
          <span className="nav-session">
            <span className="role-chip admin">{API.user.username} · ADMIN</span>
            {API.capabilities?.auth_required && (
              <button className="logout-btn" onClick={() => API.logout()}>Sign out</button>
            )}
          </span>
        )}
      </nav>

      <div className="admin-wrap">
        <div className="admin-head">
          <div>
            <div className="admin-kicker">管 · Command &amp; Telemetry</div>
            <h1>Admin Domain Console</h1>
          </div>
          <div className="admin-head-actions">
            <button className="admin-btn" onClick={loadAll} disabled={loading}>
              {loading ? 'Refreshing…' : '↻ Refresh telemetry'}
            </button>
            <Link className="admin-btn primary" to="/scan">+ Deploy New Hunt</Link>
          </div>
        </div>

        {notice && <div className={`admin-msg ${notice.err ? 'err' : ''}`}>{notice.text}</div>}

        <div className="admin-kpis">
          <div className="admin-kpi"><div className="k">Total Runs (All Types)</div><div className="v gold">{totals.runs ?? '—'}</div></div>
          <div className="admin-kpi"><div className="k">Total Findings</div><div className="v">{totals.findings ?? '—'}</div></div>
          <div className="admin-kpi"><div className="k">Confirmed (Black Flash)</div><div className="v red">{totals.confirmed ?? '—'}</div></div>
          <div className="admin-kpi"><div className="k">Static Candidates</div><div className="v gold">{totals.candidate ?? '—'}</div></div>
          <div className="admin-kpi"><div className="k">High / Critical</div><div className="v red">{totals.high_critical ?? '—'}</div></div>
          <div className="admin-kpi"><div className="k">Running Jobs</div><div className="v green">{totals.running_jobs ?? 0}</div></div>
          <div className="admin-kpi"><div className="k">Accounts</div><div className="v violet">{totals.users ?? 0}</div></div>
          <div className="admin-kpi"><div className="k">Uploads Staged</div><div className="v">{fmtBytes(totals.uploads_bytes)}</div></div>
        </div>

        <div className="admin-tabs">
          <button className={`admin-tab ${tab === 'overview' ? 'on' : ''}`} onClick={() => setTab('overview')}>
            Run Types &amp; Explorer ({totals.runs || 0})
          </button>
          <button className={`admin-tab ${tab === 'jobs' ? 'on' : ''}`} onClick={() => setTab('jobs')}>
            Jobs &amp; Logs ({(overview?.jobs || []).length})
          </button>
          <button className={`admin-tab ${tab === 'users' ? 'on' : ''}`} onClick={() => setTab('users')}>
            Users &amp; JWT Tokens ({(usersData.users || []).length})
          </button>
          <button className={`admin-tab ${tab === 'storage' ? 'on' : ''}`} onClick={() => setTab('storage')}>
            Storage, Baseline &amp; Engine
          </button>
        </div>

        {tab === 'overview' && (
          <>
            <div className="admin-panel">
              <div className="admin-panel-head">
                <h2>Total Count by Run Type (11 Weapons)</h2>
                <button className="admin-btn" onClick={() => setTypeFilter('all')}>
                  {typeFilter === 'all' ? 'Showing all types' : `Clear filter (${typeFilter})`}
                </button>
              </div>
              <div className="rt-grid">
                {runTypes.map((rt) => (
                  <button
                    key={rt.type}
                    type="button"
                    className={`rt-card ${typeFilter === rt.type ? 'on' : ''}`}
                    onClick={() => setTypeFilter((cur) => (cur === rt.type ? 'all' : rt.type))}
                  >
                    <div className="rt-top">
                      <span className="rt-label">{rt.label}</span>
                      <span className="rt-count">{rt.count}</span>
                    </div>
                    <div className="rt-slug">{rt.type}</div>
                    <div className="rt-bar">
                      <div className="rt-bar-fill" style={{ width: `${rt.count ? Math.max(8, Math.round((rt.count / maxTypeCount) * 100)) : 0}%` }} />
                    </div>
                    <div className="rt-meta">
                      {rt.findings} findings · ✓ {rt.confirmed} · ? {rt.candidate} · ✕ {rt.rejected}
                    </div>
                  </button>
                ))}
              </div>
            </div>

            <div className="admin-panel">
              <div className="admin-panel-head">
                <h2>Unified Run Ledger ({recentRuns.length})</h2>
                <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    className="admin-input"
                    style={{ width: 240 }}
                    placeholder="Filter run_id, target, type…"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </div>
              </div>
              <div className="admin-table-wrap">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>Run ID</th>
                      <th>Type</th>
                      <th>Target</th>
                      <th>Confirmed</th>
                      <th>Candidates</th>
                      <th>Rejected</th>
                      <th>Date</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentRuns.map((r) => (
                      <tr key={r.run_id}>
                        <td className="mono-cell">{r.run_id}</td>
                        <td><span className="tag-pill">{r.type}</span></td>
                        <td className="mono-cell" style={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.target}</td>
                        <td><span className={`tag-pill ${r.confirmed > 0 ? 'bad' : ''}`}>{r.confirmed}</span></td>
                        <td><span className={`tag-pill ${r.candidate > 0 ? 'warn' : ''}`}>{r.candidate}</span></td>
                        <td>{r.rejected}</td>
                        <td className="mono-cell">{fmtTime(r.started_at)}</td>
                        <td>
                          <Link className="admin-btn" to={`/report?run=${encodeURIComponent(r.run_id)}`}>Open ↗</Link>
                        </td>
                      </tr>
                    ))}
                    {recentRuns.length === 0 && (
                      <tr><td colSpan={8} style={{ color: 'var(--muted)', textAlign: 'center', padding: 24 }}>No runs match this filter.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {tab === 'jobs' && (
          <div className="admin-panel">
            <div className="admin-panel-head">
              <h2>Scan &amp; Weapon Jobs (Live + Historical Logs)</h2>
              <button className="admin-btn danger" onClick={() => handleCleanup('jobs')}>Purge Finished Logs</button>
            </div>
            <div className="admin-table-wrap">
              <table className="admin-table">
                <thead>
                  <tr>
                    <th>Job ID</th>
                    <th>Weapon</th>
                    <th>Owner</th>
                    <th>Status</th>
                    <th>Run ID</th>
                    <th>Started</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(overview?.jobs || []).map((j) => (
                    <tr key={`${j.weapon}-${j.job_id}`}>
                      <td className="mono-cell">{j.job_id}</td>
                      <td><span className="tag-pill">{j.weapon}</span></td>
                      <td className="mono-cell">{j.owner || 'system'}</td>
                      <td>
                        <span className={`tag-pill ${j.status === 'running' ? 'warn' : j.status === 'finished' ? 'ok' : 'bad'}`}>
                          {j.status}
                        </span>
                      </td>
                      <td className="mono-cell">
                        {j.run_id ? <Link style={{ color: '#93c5fd' }} to={`/report?run=${encodeURIComponent(j.run_id)}`}>{j.run_id}</Link> : '—'}
                      </td>
                      <td className="mono-cell">{fmtTime(j.started_epoch)}</td>
                      <td style={{ display: 'flex', gap: 6 }}>
                        <button className="admin-btn" onClick={() => handleViewLog(j.job_id)}>View Log</button>
                        {j.status === 'running' && (
                          <button className="admin-btn danger" onClick={() => handleAbortJob(j)}>Abort</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'users' && (
          <>
            <div className="admin-panel">
              <div className="admin-panel-head"><h2>Create User or Admin Account</h2></div>
              <form className="admin-form-grid" onSubmit={handleCreateUser}>
                <div>
                  <label className="admin-lbl">Username</label>
                  <input className="admin-input" value={newUser.username} onChange={(e) => setNewUser((p) => ({ ...p, username: e.target.value }))} placeholder="analyst1" required />
                </div>
                <div>
                  <label className="admin-lbl">Password</label>
                  <input className="admin-input" type="password" value={newUser.password} onChange={(e) => setNewUser((p) => ({ ...p, password: e.target.value }))} placeholder="min 4 chars" required />
                </div>
                <div>
                  <label className="admin-lbl">Role</label>
                  <select className="admin-select" value={newUser.role} onChange={(e) => setNewUser((p) => ({ ...p, role: e.target.value }))}>
                    <option value="user">user</option>
                    <option value="admin">admin</option>
                  </select>
                </div>
                <button className="admin-btn primary" type="submit">+ Create Account</button>
              </form>
            </div>

            <div className="admin-panel">
              <div className="admin-panel-head"><h2>Accounts ({(usersData.users || []).length})</h2></div>
              <div className="admin-table-wrap">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>Username</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>API Tokens</th>
                      <th>Last Login</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(usersData.users || []).map((u) => (
                      <tr key={u.id}>
                        <td className="mono-cell">{u.username}</td>
                        <td><span className={`tag-pill ${u.role === 'admin' ? 'admin' : ''}`}>{u.role}</span></td>
                        <td><span className={`tag-pill ${u.disabled ? 'bad' : 'ok'}`}>{u.disabled ? 'disabled' : 'active'}</span></td>
                        <td className="mono-cell">{u.active_tokens}</td>
                        <td className="mono-cell">{fmtTime(u.last_login_at)}</td>
                        <td style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <button className="admin-btn" onClick={() => handleToggleRole(u)}>
                            Make {u.role === 'admin' ? 'user' : 'admin'}
                          </button>
                          <button className="admin-btn" onClick={() => handleResetPassword(u)}>Reset PW</button>
                          <button className="admin-btn" onClick={() => handleToggleDisable(u)}>
                            {u.disabled ? 'Enable' : 'Disable'}
                          </button>
                          <button className="admin-btn danger" onClick={() => handleDeleteUser(u)}>Delete</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="admin-panel">
              <div className="admin-panel-head"><h2>Issue Signed HS256 JWT API Token</h2></div>
              <form className="admin-form-grid" onSubmit={handleIssueToken}>
                <div>
                  <label className="admin-lbl">For User</label>
                  <select className="admin-select" value={tokForm.username} onChange={(e) => setTokForm((p) => ({ ...p, username: e.target.value }))}>
                    {(usersData.users || []).map((u) => (
                      <option key={u.id} value={u.username}>{u.username} ({u.role})</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="admin-lbl">Label</label>
                  <input className="admin-input" value={tokForm.label} onChange={(e) => setTokForm((p) => ({ ...p, label: e.target.value }))} placeholder="ci-runner" />
                </div>
                <div>
                  <label className="admin-lbl">Expires (Days)</label>
                  <input className="admin-input" type="number" min={1} max={365} value={tokForm.expires_days} onChange={(e) => setTokForm((p) => ({ ...p, expires_days: Number(e.target.value || 30) }))} />
                </div>
                <button className="admin-btn primary" type="submit">Mint JWT Token</button>
              </form>

              {mintedToken && (
                <div className="admin-secret-box">
                  <div style={{ marginBottom: 6, color: '#34d399' }}>
                    Copy this HS256 JWT now — only its prefix is displayed later:
                  </div>
                  <div>{mintedToken.token}</div>
                </div>
              )}

              <div className="admin-table-wrap" style={{ marginTop: 18 }}>
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>Label</th>
                      <th>User</th>
                      <th>Role</th>
                      <th>Prefix</th>
                      <th>Expires</th>
                      <th>State</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {(usersData.tokens || []).map((t) => (
                      <tr key={t.id}>
                        <td>{t.label}</td>
                        <td className="mono-cell">{t.username}</td>
                        <td><span className={`tag-pill ${t.role === 'admin' ? 'admin' : ''}`}>{t.role}</span></td>
                        <td className="mono-cell">{t.prefix}</td>
                        <td className="mono-cell">{fmtTime(t.expires_at)}</td>
                        <td><span className={`tag-pill ${t.revoked ? 'bad' : 'ok'}`}>{t.revoked ? 'revoked' : 'active'}</span></td>
                        <td>
                          {!t.revoked && (
                            <button className="admin-btn danger" onClick={() => handleRevokeToken(t.id)}>Revoke</button>
                          )}
                        </td>
                      </tr>
                    ))}
                    {(usersData.tokens || []).length === 0 && (
                      <tr><td colSpan={7} style={{ color: 'var(--muted)' }}>No API tokens issued yet.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="admin-panel">
              <div className="admin-panel-head"><h2>Recent Auth &amp; Admin Audit Log</h2></div>
              <div className="admin-table-wrap">
                <table className="admin-table">
                  <thead><tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Detail</th></tr></thead>
                  <tbody>
                    {(usersData.audit || []).map((a) => (
                      <tr key={a.id}>
                        <td className="mono-cell">{fmtTime(a.at)}</td>
                        <td className="mono-cell">{a.actor}</td>
                        <td><span className="tag-pill">{a.role}</span></td>
                        <td className="mono-cell">{a.action}</td>
                        <td className="mono-cell">{a.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {tab === 'storage' && (
          <>
            <div className="admin-panel">
              <div className="admin-panel-head">
                <h2>Storage &amp; Engine Capabilities</h2>
                <div style={{ display: 'flex', gap: 10 }}>
                  <button className="admin-btn danger" onClick={() => handleCleanup('uploads')}>Purge All Uploads</button>
                  <button className="admin-btn danger" onClick={() => handleCleanup('jobs')}>Purge Finished Job Logs</button>
                </div>
              </div>
              <div className="admin-kpis" style={{ marginBottom: 16 }}>
                <div className="admin-kpi"><div className="k">SQLite DB Size</div><div className="v">{fmtBytes(overview?.storage?.db_bytes)}</div></div>
                <div className="admin-kpi"><div className="k">Uploads ({overview?.storage?.uploads_count || 0})</div><div className="v gold">{fmtBytes(overview?.storage?.uploads_bytes)}</div></div>
                <div className="admin-kpi"><div className="k">Job Logs ({overview?.storage?.jobs_count || 0})</div><div className="v">{fmtBytes(overview?.storage?.jobs_bytes)}</div></div>
                <div className="admin-kpi"><div className="k">Stored JSON Reports</div><div className="v violet">{overview?.storage?.reports_count || 0}</div></div>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <span className={`tag-pill ${overview?.system?.hosted ? 'warn' : 'ok'}`}>
                  mode: {overview?.system?.hosted ? 'HOSTED' : 'LOCAL'}
                </span>
                <span className={`tag-pill ${overview?.system?.auth_required ? 'ok' : 'warn'}`}>
                  auth: {overview?.system?.auth_required ? 'JWT REQUIRED' : 'OPEN (--no-auth)'}
                </span>
                {Object.entries(overview?.system?.tools || {}).map(([k, ok]) => (
                  <span key={k} className={`tag-pill ${ok ? 'ok' : 'bad'}`}>
                    {k}: {ok ? 'ready' : 'missing'}
                  </span>
                ))}
              </div>
            </div>

            <div className="admin-panel">
              <div className="admin-panel-head"><h2>Baseline Suppressions ({baseline.length})</h2></div>
              <div className="admin-table-wrap">
                <table className="admin-table">
                  <thead><tr><th>Fingerprint</th><th>Rule</th><th>Reason</th><th>Accepted</th><th></th></tr></thead>
                  <tbody>
                    {baseline.map((b) => (
                      <tr key={b.fingerprint}>
                        <td className="mono-cell">{b.fingerprint}</td>
                        <td className="mono-cell">{b.rule_id || '—'}</td>
                        <td>{b.reason || '—'}</td>
                        <td className="mono-cell">{fmtTime(b.accepted_at)}</td>
                        <td><button className="admin-btn danger" onClick={() => handleRemoveBaseline(b.fingerprint)}>Remove</button></td>
                      </tr>
                    ))}
                    {baseline.length === 0 && (
                      <tr><td colSpan={5} style={{ color: 'var(--muted)' }}>Baseline is empty.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </div>

      {logModal && (
        <div className="admin-log-modal" onClick={() => setLogModal(null)}>
          <div className="admin-log-box" onClick={(e) => e.stopPropagation()}>
            <div className="admin-panel-head" style={{ padding: '14px 18px', borderBottom: '1px solid var(--line)', margin: 0 }}>
              <span className="mono-cell">job log · {logModal.job_id}</span>
              <button className="admin-btn" onClick={() => setLogModal(null)}>Close</button>
            </div>
            <pre>{logModal.log || '(empty log)'}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
