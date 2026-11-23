import { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { RUN, FINDINGS } from '../data.js';
import API from '../api.js';
import '../styles/report.css';

export default function Report() {
  useEffect(() => {
    const cleanups = [];
    const on = (t, e, f, o) => { t.addEventListener(e, f, o); cleanups.push(() => t.removeEventListener(e, f, o)); };

    const entries = document.getElementById('entries');
    function render(filter) {
      entries.innerHTML = '';
      FINDINGS.filter(f => filter === 'all' || f.status === filter).forEach(f => {
        const el = document.createElement('article');
        el.className = 'entry';
        el.id = f.id;
        el.innerHTML = `
          <div class="verdict-col"><div class="verdict ${f.status}">${f.status}</div></div>
          <div>
            <h2>${f.t}</h2>
            <p class="dek">${f.d}</p>
            <div class="meta">
              <span>${f.id}</span><span>${f.check}</span>
              <span class="sev-${f.sev}">${f.sev === 'none' ? 'no severity' : 'severity: ' + f.sev}</span>
            </div>
            <div class="more">▼ read evidence &amp; predicate</div>
            <div class="body">
              <h4>Verification predicate</h4>
              <div class="pred">${f.pred}</div>
              <h4>Evidence</h4>
              <div class="ev">${f.ev}</div>
              ${f.chain ? `<div class="chain-note">⛓ part of attack chain: ${f.chain}</div>` : ''}
              <div class="actions">
                <button class="btn" onclick="event.stopPropagation();note('Re-verifying ${f.id}…')">⟳ Re-verify</button>
                <button class="btn ghost" onclick="event.stopPropagation();note('Issue drafted for ${f.id} (dry-run)')">↗ Export issue</button>
                <button class="btn ghost" onclick="location.href='/#proof'">View in dashboard →</button>
              </div>
            </div>
          </div>`;
        el.onclick = () => el.classList.toggle('open');
        entries.appendChild(el);
      });
      // deep-link support: #f-001 opens that entry
      if (location.hash) {
        const target = document.querySelector(location.hash);
        if (target && target.classList.contains('entry')) {
          target.classList.add('open');
          setTimeout(() => target.scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);
        }
      }
    }
    document.querySelectorAll('.ftab').forEach(b => b.onclick = () => {
      document.querySelectorAll('.ftab').forEach(x => x.classList.remove('on'));
      b.classList.add('on'); render(b.dataset.f);
    });
    function note(msg) {
      const t = document.createElement('div');
      t.style.cssText = 'position:fixed;bottom:24px;right:24px;background:var(--ink);color:var(--paper);font-family:var(--mono);font-size:11px;padding:12px 18px;border-radius:4px;z-index:9';
      t.textContent = msg; document.body.appendChild(t);
      setTimeout(() => { t.style.opacity = 0; t.style.transition = 'opacity .4s'; setTimeout(() => t.remove(), 400); }, 2400);
    }
    window.note = note;
    cleanups.push(() => { delete window.note; });
    render('all');

    /* ---------------- live backend wiring (no design changes) ---------------- */
    const badge = document.createElement('div');
    badge.className = 'live-badge';
    badge.textContent = '… probing dashboard';
    document.body.appendChild(badge);
    cleanups.push(() => badge.remove());

    const W1 = ['zero','one','two','three','four','five','six','seven','eight','nine','ten','eleven','twelve','thirteen','fourteen','fifteen','sixteen','seventeen','eighteen','nineteen'];
    const W10 = ['','','twenty','thirty','forty','fifty','sixty','seventy','eighty','ninety'];
    function words(n) {
      n = Math.max(0, Math.min(999, Math.round(n)));
      if (n < 20) return W1[n];
      if (n < 100) return W10[Math.floor(n / 10)] + (n % 10 ? '-' + W1[n % 10] : '');
      return W1[Math.floor(n / 100)] + ' hundred' + (n % 100 ? ' ' + words(n % 100) : '');
    }
    const cap = s => s.charAt(0).toUpperCase() + s.slice(1);

    function paint() {
      const A = API;
      if (!A.live) {
        badge.innerHTML = '○ demo dataset — backend offline (challenger dashboard --port 8000)';
        return;
      }
      badge.innerHTML = '● live — ' + RUN.id + ' · ' + RUN.target.replace(/^https?:\/\//, '');

      // headline verdict counts, in the broadsheet's own voice
      const h1 = document.querySelector('.lede h1');
      if (h1) h1.innerHTML = cap(words(RUN.stats.confirmed)) + ' findings, <span class="stamp-word">proven</span>. ' + cap(words(RUN.stats.rejected)) + ', disproven.';
      const sf = document.querySelector('.standfirst');
      if (sf) sf.innerHTML = sf.innerHTML.replace('staging.app.example', RUN.target.replace(/^https?:\/\//, ''));

      // summary box rows (dedupe / P1 rows aren't exposed by the API — honest dash)
      const vals = document.querySelectorAll('.summary-box .srow .v');
      const live = [RUN.stats.confirmed, RUN.stats.rejected, RUN.stats.inconclusive, RUN.stats.errors, '—', '—'];
      vals.forEach((el, i) => { if (live[i] != null) el.textContent = live[i]; });

      // filter tab counts
      const counts = { all: FINDINGS.length, confirmed: 0, rejected: 0, inconclusive: 0 };
      FINDINGS.forEach(f => { if (counts[f.status] != null) counts[f.status]++; });
      document.querySelectorAll('.ftab .n').forEach(n => {
        const f = n.closest('.ftab').dataset.f;
        if (counts[f] != null) n.textContent = counts[f];
      });

      render(document.querySelector('.ftab.on')?.dataset.f || 'all');
    }
    on(document, 'itadori:data', paint);
    API.ready.then(paint);

    // lazy real evidence: expand an entry -> fetch its observations once
    const origRender = render;
    render = function (filter) {
      origRender(filter);
      document.querySelectorAll('#entries .entry').forEach(el => {
        const f = FINDINGS.find(x => x.id === el.id);
        if (f && f._live && !f.ev) {
          const evEl = el.querySelector('.ev');
          if (evEl) evEl.textContent = '(expand to load evidence from the run store)';
          el.addEventListener('click', () => {
            if (f.ev) return;
            if (evEl) evEl.textContent = 'fetching evidence…';
            API.evidence(f).then(() => { if (evEl) evEl.textContent = f.ev; });
          });
        }
      });
    };

    return () => { cleanups.forEach(fn => { try { fn(); } catch (_) {} }); };
  }, []);

  return (
    <div className="report-page">
      <div className="page">
        <header>
          <div className="nameplate"><Link to="/"><span className="kj">虎杖</span>The Itadori <em>Report</em></Link></div>
          <div className="doc-meta">RUN-7F3A9C21 · STAGING.APP.EXAMPLE<br />1 NOVEMBER 2026 · 46 CHECKS · 6M 12S</div>
        </header>

        <Link className="back" to="/">← back to the cinematic dashboard</Link>
        <Link className="back" to="/scan" style={{ marginLeft: 24 }}>deploy a new hunt 展開 →</Link>

        <section className="lede">
          <div>
            <h1>Twenty-three findings, <span className="stamp-word">proven</span>. One hundred thirty-one, disproven.</h1>
            <p className="standfirst">An authorised assessment of staging.app.example, conducted under a binding vow — the kill chain stops at exploitation confirmation. Every claim herein carries its evidence and the precise condition under which it would break: we report what we can defend, and we retract what we cannot. <span style={{ fontFamily: "'Shippori Mincho',serif", fontStyle: 'normal' }}>証拠のみ、推測なし。</span></p>
          </div>
          <aside className="summary-box">
            <h3>Verdict Summary</h3>
            <div className="srow"><span className="k">Confirmed</span><span className="v confirmed">23</span></div>
            <div className="srow"><span className="k">Rejected</span><span className="v rejected">131</span></div>
            <div className="srow"><span className="k">Inconclusive</span><span className="v inconclusive">14</span></div>
            <div className="srow"><span className="k">Check errors</span><span className="v">3</span></div>
            <div className="srow"><span className="k">Raw → deduplicated</span><span className="v">3798 → 171</span></div>
            <div className="srow"><span className="k">P1 priority / KEV</span><span className="v">7 / 2</span></div>
          </aside>
        </section>

        <aside className="pullquote">
          <div className="pq-tag">Attack Chain · Session Hijack via XSS</div>
          <blockquote>"A browser-verified XSS and a script-readable session cookie. Separately, medium. Together: any user's account, one pasted link away."</blockquote>
          <div className="attr">f-001 → f-014 · assembled by the chaining engine · severity HIGH</div>
        </aside>

        <nav className="filter-bar">
          <span className="lbl">Verdict</span>
          <button className="ftab on" data-f="all">All <span className="n">171</span></button>
          <button className="ftab" data-f="confirmed">Confirmed <span className="n">23</span></button>
          <button className="ftab" data-f="rejected">Rejected <span className="n">131</span></button>
          <button className="ftab" data-f="inconclusive">Inconclusive <span className="n">14</span></button>
          <button className="print-btn" onClick={() => window.print()}>⎙ Print / PDF</button>
        </nav>

        <main id="entries"></main>

        <footer>
          <span>Itadori 虎杖 · proof-driven assessment</span>
          <span>binding vow 縛り · kill-chain capped at exploitation confirmation</span>
          <span>re-verify any finding: challenger verify &lt;id&gt;</span>
        </footer>
      </div>
    </div>
  );
}
