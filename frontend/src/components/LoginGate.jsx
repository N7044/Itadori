import { useState } from 'react';
import { Link } from 'react-router-dom';
import API from '../api.js';
import '../styles/auth.css';

export default function LoginGate({ onSuccess }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [tokenMode, setTokenMode] = useState(false);
  const [apiToken, setApiToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function handleLogin(e) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      await API.login(username.trim(), password);
      if (onSuccess) onSuccess();
    } catch (err) {
      setError(err.message.replace(/^\/api\/login\s*->\s*HTTP\s*\d+:\s*/i, '') || 'Invalid credentials');
    } finally {
      setBusy(false);
    }
  }

  async function handleTokenUnlock(e) {
    e.preventDefault();
    const t = apiToken.trim();
    if (!t) return;
    setError('');
    setBusy(true);
    try {
      API.setToken(t);
      await API.refresh();
      if (API.authRequired) {
        API.setToken('');
        setError('Invalid or expired JWT / access token');
      } else if (onSuccess) {
        onSuccess();
      }
    } catch (err) {
      API.setToken('');
      setError(err.message || 'Token rejected');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-gate">
      <div className="auth-card">
        <div className="auth-brand">
          <span className="kj">虎杖</span>
          <span>ITAD<em>O</em>RI</span>
          {API.capabilities?.hosted && <span className="auth-hosted-tag">HOSTED</span>}
        </div>

        <h2>Sign in to Domain</h2>
        <p className="auth-sub">
          Authenticate as a <b>User</b> or <b>Admin</b>. The server issues a signed HS256 JWT session cookie automatically — no manual token pasting needed.
        </p>

        <div className="auth-roles-info">
          <div className="auth-role-box u">
            <strong>User</strong>
            Launch scans, upload artifacts, review reports, manage baseline.
          </div>
          <div className="auth-role-box a">
            <strong>Admin</strong>
            Run-type totals, all jobs &amp; logs, user &amp; JWT management, storage cleanup.
          </div>
        </div>

        {error && <div className="auth-err">{error}</div>}

        {!tokenMode ? (
          <form onSubmit={handleLogin}>
            <div className="auth-field">
              <label htmlFor="loginUser">Username</label>
              <input
                id="loginUser"
                type="text"
                autoComplete="username"
                placeholder="admin or user"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div className="auth-field">
              <label htmlFor="loginPass">Password</label>
              <input
                id="loginPass"
                type="password"
                autoComplete="current-password"
                placeholder="••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            <button className="auth-submit" type="submit" disabled={busy}>
              {busy ? 'Authenticating…' : 'Sign in 展開'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleTokenUnlock}>
            <div className="auth-field">
              <label htmlFor="loginToken">JWT / API Token</label>
              <input
                id="loginToken"
                type="password"
                autoComplete="off"
                placeholder="Paste Bearer JWT or static --token"
                value={apiToken}
                onChange={(e) => setApiToken(e.target.value)}
                required
              />
            </div>
            <button className="auth-submit" type="submit" disabled={busy}>
              {busy ? 'Verifying token…' : 'Unlock with Token'}
            </button>
          </form>
        )}

        <div className="auth-token-toggle" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="auth-link-btn"
            onClick={() => { setError(''); setTokenMode((v) => !v); }}
          >
            {tokenMode ? '← Back to username & password login' : 'Have an API JWT / --token instead? →'}
          </button>
          <Link to="/welcome" className="auth-link-btn" style={{ textDecoration: 'none' }}>
            Overview →
          </Link>
        </div>
      </div>
    </div>
  );
}
