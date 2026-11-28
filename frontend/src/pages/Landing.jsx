import { Link } from 'react-router-dom';
import API from '../api.js';
import '../styles/landing.css';
import '../styles/auth.css';

const WEAPONS = [
  { kj: '領', slug: 'dast', name: 'URL Domain Scan', desc: '46 proof-driven DAST techniques across web, auth, API, GraphQL, and gRPC targets.' },
  { kj: '碁', slug: 'repo-scan', name: 'Repo Scan (SAST)', desc: 'AST sink tracing, secrets detection, and OSV dependency CVEs over local or GitHub trees.' },
  { kj: '歴', slug: 'git-scan', name: 'Git History Scan', desc: 'Walk commit history for secrets deleted from HEAD but never rotated.' },
  { kj: '解', slug: 'apk-scan', name: 'APK Scan', desc: 'Static Android teardown: manifest audit, exported components, endpoints, buried keys.' },
  { kj: '機', slug: 'desktop-scan', name: 'Desktop Scan', desc: 'PE hardening flags, .NET metadata, Electron .asar config, and embedded endpoints.' },
  { kj: '深', slug: 'deep-scan', name: 'Deep Scan', desc: 'Control-flow call-graph recovery proving which dangerous calls are reachable from entry.' },
  { kj: '動', slug: 'runtime-scan', name: 'Runtime Scan', desc: 'Frida-backed live instrumentation for native/Android network and crypto behavior.' },
  { kj: '模', slug: 'emu-scan', name: 'Emulation Scan', desc: 'Sandboxed Unicorn + Capstone CPU emulation safely executing binaries without native runs.' },
  { kj: '果', slug: 'ipa-scan', name: 'IPA Scan', desc: 'Static iOS archive inspection: Info.plist permissions, ATS, entitlements, endpoints.' },
  { kj: '逆', slug: 'rev-scan', name: 'Reverse Engineering', desc: 'Function-level disassembly and decompilation summaries for compiled binaries.' },
  { kj: '全', slug: 'mission', name: 'Full Mission', desc: 'Orchestrated multi-blade pipeline combining applicable scanners against one target.' },
];

export default function Landing() {
  const authed = !!API.user;
  const isAdmin = API.isAdmin();

  return (
    <div className="landing-page">
      <div className="glow a"></div>
      <div className="glow b"></div>

      <nav className="z">
        <div className="brand"><span className="kj">虎杖</span>ITAD<em>O</em>RI</div>
        <div className="spacer"></div>
        <a href="#weapons">Weapons</a>
        <a href="#vow">Binding Vow</a>
        <a href="#roles">User &amp; Admin</a>
        {authed ? (
          <>
            <Link className="pill" to="/scan">New Hunt 展開</Link>
            {isAdmin && <Link className="pill admin-pill" to="/admin">Admin 管</Link>}
            <span className="nav-session">
              <span className={`role-chip ${isAdmin ? 'admin' : ''}`}>
                {API.user.username} · {API.user.role}
              </span>
            </span>
          </>
        ) : (
          <Link className="pill" to="/login">Sign In 展開</Link>
        )}
      </nav>

      <header className="landing-hero">
        <div className="landing-kanji" aria-hidden="true">虎</div>
        <div className="landing-kicker">
          <span className="kj">黒閃</span>11 weapons · 46 techniques · proof-driven security engine
        </div>
        <h1 className="landing-h1">
          Proof, <span className="stroke">not</span> <span className="grad">guesses.</span>
        </h1>
        <p className="landing-sub">
          <b>Itadori</b> is an evidence-first offensive &amp; binary security platform. Every web probe, source audit, git secret hunt, and binary teardown carries receipts, verification predicates, and an audit log — capped strictly under the Binding Vow.
        </p>

        <div className="landing-ctas">
          {authed ? (
            <>
              <Link className="landing-btn-primary" to="/">Open Live Dashboard →</Link>
              <Link className="landing-btn-ghost" to="/scan">Deploy New Hunt</Link>
              {isAdmin && <Link className="landing-btn-ghost" to="/admin">Admin Console 管</Link>}
            </>
          ) : (
            <>
              <Link className="landing-btn-primary" to="/login">Sign In to Console 展開 →</Link>
              <a className="landing-btn-ghost" href="#weapons">Explore 11 Weapons ↓</a>
            </>
          )}
        </div>

        <div className="landing-metrics">
          <div className="landing-metric">
            <div className="n violet">11</div>
            <div className="l">integrated scan weapons</div>
          </div>
          <div className="landing-metric">
            <div className="n red">46</div>
            <div className="l">active &amp; passive web checks</div>
          </div>
          <div className="landing-metric">
            <div className="n gold">HS256</div>
            <div className="l">JWT role auth (User + Admin)</div>
          </div>
          <div className="landing-metric">
            <div className="n green">100%</div>
            <div className="l">evidence-backed verdicts</div>
          </div>
        </div>
      </header>

      <section id="weapons" className="landing-sec">
        <div className="landing-sec-tag"><span className="kj">武</span>The Arsenal</div>
        <h2>Eleven blades in one console.</h2>
        <p className="landing-sec-sub">
          Inspect live HTTP APIs, source repositories, git history, mobile packages, and compiled executables from a single unified report format.
        </p>
        <div className="landing-weapons">
          {WEAPONS.map((w) => (
            <div key={w.slug} className="landing-weapon">
              <div className="top">
                <span className="kj">{w.kj}</span>
                <span className="slug">{w.slug}</span>
              </div>
              <h3>{w.name}</h3>
              <p>{w.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="vow" className="landing-sec">
        <div className="landing-vow">
          <div className="landing-vow-seal">誓</div>
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="landing-sec-tag" style={{ marginBottom: 6 }}><span className="kj">縛り</span>The Binding Vow</div>
            <h2 style={{ fontSize: 26, marginBottom: 10 }}>Confirmed. Rejected. Candidate. Never fabricated.</h2>
            <p style={{ color: 'var(--muted)', lineHeight: 1.65, fontSize: 15 }}>
              Active exploitation probes stop strictly at <b>exploitation confirmation</b> — no persistence, installation, or command-and-control. Static analyzers clearly separate <b>candidates</b> needing review from actively <b>confirmed</b> findings. <span style={{ fontFamily: 'var(--jp)', color: '#f4f1fa' }}>証拠のみ、推測なし。</span>
            </p>
          </div>
        </div>
      </section>

      <section id="roles" className="landing-sec">
        <div className="landing-sec-tag"><span className="kj">鍵</span>Access Control</div>
        <h2>Two logins: User &amp; Admin.</h2>
        <p className="landing-sec-sub">
          Sign in once to receive an HttpOnly HS256 JWT session cookie — no raw token juggling required for browser scans or report exports.
        </p>
        <div className="landing-roles">
          <div className="landing-role-card user">
            <span className="landing-role-badge">Role · User</span>
            <h3>Operator Console</h3>
            <ul>
              <li>Deploy URL DAST, Repo, Git, APK, Desktop, Deep, Emu, IPA, and Mission scans</li>
              <li>Upload target archives or binaries safely in hosted or local mode</li>
              <li>Review broadsheet HTML/JSON/SARIF reports and manage baselines</li>
            </ul>
          </div>
          <div className="landing-role-card admin">
            <span className="landing-role-badge">Role · Admin</span>
            <h3>Command &amp; Telemetry Console</h3>
            <ul>
              <li>Live run-type count breakdown across all 11 weapons + severity totals</li>
              <li>Unified run ledger, live &amp; historical job logs, and subprocess abort</li>
              <li>Create User/Admin accounts, mint or revoke HS256 JWT API tokens, purge uploads &amp; logs</li>
            </ul>
          </div>
        </div>
      </section>

      <footer className="landing-footer">
        <div className="note">ITADORI 虎杖 · Proof-Driven Security Assessment Platform · 証拠のみ、推測なし。</div>
        <Link className="landing-btn-primary" to={authed ? '/' : '/login'}>
          {authed ? 'Go to Dashboard →' : 'Sign In Now →'}
        </Link>
      </footer>
    </div>
  );
}
