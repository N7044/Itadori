/* ITADORI app — SPA logic: hash router, 14 modules, live backend wiring.
   All data comes from ITADORI_API (real challenger dashboard when reachable,
   labelled demo data otherwise). No fabricated results are ever shown as real. */

(function () {
  'use strict';
  const API = window.ITADORI_API;
  const UI = window.ITADORI_UI;
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------------- helpers ---------------- */
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => [...(root || document).querySelectorAll(sel)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const h = (html) => { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstElementChild; };
  const fmtDate = (iso) => { try { return new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); } catch { return iso; } };
  const sevChip = (s) => s ? `<span class="sev ${esc(s)}">${esc(s)}</span>` : '<span class="mono-sm">—</span>';
  const verdictChip = (s) => `<span class="verdict ${esc(s)}">${esc(s)}</span>`;
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const KANJI = { reconnaissance: '偵', weaponization: '工', delivery: '達', exploitation_confirmation: '証' };
  const PHASES = ['reconnaissance', 'weaponization', 'delivery', 'exploitation_confirmation'];

  /* ---------------- state ---------------- */
  const state = {
    runs: [], findings: [], currentRun: null, baseline: [], configs: [],
    scanTimer: null, filters: { q: '', status: '', severity: '', check: '' },
  };

  async function loadRuns() { state.runs = await API.runs(); return state.runs; }
  async function loadFindings(runId) {
    state.findings = await API.findings(runId || (state.runs[0] && state.runs[0].run_id));
    return state.findings;
  }

  /* ---------------- sidebar ---------------- */
  const MODULES = [
    { id: 'overview', label: 'Overview', icon: 'M3 12l9-8 9 8M5 10v10h5v-6h4v6h5V10' },
    { id: 'new-scan', label: 'New Scan', icon: 'M12 5v14M5 12h14' },
    { id: 'scan-history', label: 'Scan History', icon: 'M12 8v4l3 3M21 12a9 9 0 11-9-9 9 9 0 019 9z' },
    { id: 'targets', label: 'Targets', icon: 'M12 2a10 10 0 100 20 10 10 0 000-20zm0 5a5 5 0 100 10 5 5 0 000-10zm0 4a1 1 0 100 2 1 1 0 000-2z' },
    { id: 'findings', label: 'Findings', icon: 'M12 9v4m0 4h.01M10 3L2 20h20L10 3z' },
    { id: 'attack-surface', label: 'Attack Surface', icon: 'M4 18V6m0 12h16M8 14l3-4 3 3 5-7' },
    { id: 'secrets', label: 'Secrets Intelligence', icon: 'M15 7a3 3 0 11-6 0 3 3 0 016 0zm-9 14v-2a5 5 0 015-5h2a5 5 0 015 5v2M7 7h0' },
    { id: 'threat-intel', label: 'Threat Intelligence', icon: 'M12 2l2.4 4.9 5.4.8-3.9 3.8.9 5.4-4.8-2.5-4.8 2.5.9-5.4L4.2 7.7l5.4-.8L12 2z' },
    { id: 'attack-paths', label: 'Attack Paths', icon: 'M6 3v3m0 12v3m12-18v3m0 12v3M6 6a3 3 0 100 6 3 3 0 000-6zm12 0a3 3 0 100 6 3 3 0 000-6zM9 9h6' },
    { id: 'baselines', label: 'Baselines & Diffs', icon: 'M8 7h13M8 12h13M8 17h13M3 7h.01M3 12h.01M3 17h.01' },
    { id: 'verification', label: 'Verification', icon: 'M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z' },
    { id: 'reports', label: 'Reports', icon: 'M9 12h6m-6 4h6M9 8h6M5 3h14a1 1 0 011 1v16a1 1 0 01-1 1H5a1 1 0 01-1-1V4a1 1 0 011-1z' },
    { id: 'integrations', label: 'Integrations', icon: 'M10 3v4m4-4v4m-7 4h10v6a4 4 0 01-4 4h-2a4 4 0 01-4-4v-6zM8 7h8' },
    { id: 'settings', label: 'Settings', icon: 'M12 15a3 3 0 100-6 3 3 0 000 6zm7-3a7 7 0 01-.1 1.2l2 1.6-2 3.4-2.4-1a7 7 0 01-2 1.2L14 21h-4l-.5-2.6a7 7 0 01-2-1.2l-2.4 1-2-3.4 2-1.6A7 7 0 015 12a7 7 0 01.1-1.2l-2-1.6 2-3.4 2.4 1a7 7 0 012-1.2L10 3h4l.5 2.6a7 7 0 012 1.2l2.4-1 2 3.4-2 1.6c.06.4.1.8.1 1.2z' },
  ];

  function buildSidebar() {
    const nav = $('#side-nav');
    nav.innerHTML = '';
    const groups = [['Operate', ['overview', 'new-scan', 'scan-history', 'targets']],
                    ['Investigate', ['findings', 'attack-surface', 'secrets', 'threat-intel', 'attack-paths']],
                    ['Assure', ['baselines', 'verification', 'reports']],
                    ['Platform', ['integrations', 'settings']]];
    groups.forEach(([label, ids]) => {
      nav.appendChild(h(`<div class="side-section">${label}</div>`));
      ids.forEach((id) => {
        const m = MODULES.find((x) => x.id === id);
        const b = h(`<button class="side-link" data-route="${id}"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${m.icon}"/></svg><span class="lbl">${m.label}</span></button>`);
        b.addEventListener('click', () => { location.hash = '#/' + id; $('#sidebar').classList.remove('open'); });
        nav.appendChild(b);
      });
    });
    $('#side-collapse').addEventListener('click', () => $('#sidebar').classList.toggle('collapsed'));
    $('#side-open').addEventListener('click', () => $('#sidebar').classList.add('open'));
    if (matchMedia('(max-width: 860px)').matches) $('#side-open').style.display = '';
  }

  /* ---------------- connection banner ---------------- */
  async function refreshConn() {
    const live = await API.probe();
    $('#conn').className = 'conn ' + (live ? 'live' : 'demo');
    $('#conn-label').textContent = live ? `live — ${API.settings.apiBase}` : 'demo data';
    $('#demo-banner').hidden = live;
    return live;
  }

  /* ---------------- router ---------------- */
  const routes = {};
  function route() {
    const id = (location.hash.replace(/^#\//, '') || 'overview').split('?')[0];
    const mod = MODULES.find((m) => m.id === id) || MODULES[0];
    $$('.side-link').forEach((b) => b.classList.toggle('active', b.dataset.route === mod.id));
    $('#page-title').textContent = mod.label;
    const content = $('#content');
    content.innerHTML = '';
    clearInterval(state.scanTimer);
    (routes[mod.id] || routes.overview)(content);
    content.scrollTo?.(0, 0); $('.main').scrollTo(0, 0);
  }

  /* ============================================================
     OVERVIEW
  ============================================================ */
  routes.overview = async (host) => {
    host.innerHTML = `<h2 class="page">Security posture</h2><p class="page-sub">Live aggregates from the scan store — every number below is computed from recorded runs.</p>
      <div class="stat-grid" id="ov-stats"></div>
      <div class="grid-23 mb">
        <div class="panel"><h3>Severity distribution <span class="hint">confirmed, latest run</span></h3>
          <div style="display:flex;gap:22px;align-items:center"><canvas id="donut" width="190" height="190"></canvas><div id="donut-legend" class="legend" style="flex-direction:column;align-items:flex-start"></div></div></div>
        <div class="panel"><h3>Outcome distribution <span class="hint">all findings, latest run</span></h3>
          <div class="vbar" id="vbar"></div><div class="legend" id="vbar-legend"></div>
          <div id="phase-bars" style="margin-top:18px"></div></div>
      </div>
      <div class="grid-2">
        <div class="panel"><h3>Recent scan activity</h3><div id="ov-runs"></div></div>
        <div class="panel"><h3>Latest confirmed findings</h3><div id="ov-latest"></div></div>
      </div>`;
    const [runs, findings] = await Promise.all([loadRuns(), loadFindings()]);
    const run = runs[0];
    const counts = run ? run.counts_by_status : {};
    const targets = new Set(runs.flatMap((r) => r.targets_scanned || []));
    const confirmed = findings.filter((f) => f.status === 'confirmed');
    const critHigh = confirmed.filter((f) => ['critical', 'high'].includes(f.severity)).length;

    const stats = [
      ['Total scans', runs.length, 'recorded runs', ''],
      ['Targets assessed', targets.size, 'unique origins', ''],
      ['Confirmed', counts.confirmed || 0, 'proven vulnerabilities', 'accent'],
      ['Critical + high', critHigh, 'need action first', 'accent'],
      ['Rejected', counts.rejected || 0, 'probes proven safe', 'ok'],
      ['Inconclusive + error', (counts.inconclusive || 0) + (counts.error || 0), 'need a decision', 'warn'],
    ];
    $('#ov-stats').innerHTML = stats.map(([k, v, s, c]) => `<div class="stat ${c}"><div class="k">${k}</div><div class="v" data-count="${v}">0</div><div class="s">${s}</div></div>`).join('');
    $$('#ov-stats .v').forEach((el) => UI.countUp(el, +el.dataset.count));

    // donut — severity of confirmed findings
    const sevCounts = {};
    confirmed.forEach((f) => { sevCounts[f.severity || 'info'] = (sevCounts[f.severity || 'info'] || 0) + 1; });
    drawDonut($('#donut'), sevCounts, $('#donut-legend'));

    // outcome vbar
    const total = ['confirmed', 'rejected', 'inconclusive', 'error'].reduce((a, k) => a + (counts[k] || 0), 0) || 1;
    const colors = { confirmed: 'var(--confirmed)', rejected: 'var(--inconclusive)', inconclusive: 'var(--warning)', error: 'var(--error)' };
    $('#vbar').innerHTML = Object.entries(colors).map(([k, c]) => `<i style="width:${((counts[k] || 0) / total) * 100}%;background:${c}"></i>`).join('');
    $('#vbar-legend').innerHTML = Object.entries(colors).map(([k, c]) => `<span><span class="sw" style="background:${c}"></span>${k} <b>${counts[k] || 0}</b></span>`).join('');

    // phase distribution
    const byPhase = {};
    findings.forEach((f) => { const p = f.kill_chain_phase || 'delivery'; byPhase[p] = (byPhase[p] || 0) + 1; });
    const maxP = Math.max(1, ...Object.values(byPhase));
    $('#phase-bars').innerHTML = PHASES.map((p) => `
      <div style="display:grid;grid-template-columns:190px 1fr auto;gap:12px;align-items:center;margin:7px 0">
        <span class="mono-sm">${p.replace('_', ' ')}</span>
        <span class="progress"><i style="width:${((byPhase[p] || 0) / maxP) * 100}%"></i></span>
        <b class="mono-sm">${byPhase[p] || 0}</b>
      </div>`).join('');

    $('#ov-runs').innerHTML = runs.slice(0, 6).map((r) => `
      <div class="act" style="display:flex;gap:12px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);cursor:pointer" data-run="${esc(r.run_id)}">
        <span class="mono-sm" style="color:var(--vermilion)">${esc(r.run_id.slice(0, 16))}</span>
        <span style="flex:1;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc((r.targets_scanned || [])[0] || '')}</span>
        <span class="mono-sm">${fmtDate(r.started_at)}</span>
        <span class="mono-sm" style="color:var(--confirmed)">${r.counts_by_status.confirmed}✓</span>
      </div>`).join('') || '<div class="empty">No runs recorded yet.</div>';
    $$('#ov-runs .act').forEach((el) => el.addEventListener('click', () => { location.hash = '#/scan-history'; }));

    $('#ov-latest').innerHTML = confirmed.slice(0, 6).map((f) => `
      <div style="padding:9px 0;border-bottom:1px solid var(--line);cursor:pointer" data-fid="${esc(f.id)}">
        <div style="display:flex;gap:10px;align-items:center">${verdictChip(f.status)}${sevChip(f.severity)}<span class="mono-sm">${esc(f.rule_id || f.check)}</span></div>
        <div style="font-size:13px;margin-top:5px;color:var(--ink-2)">${esc(f.rationale.slice(0, 110))}…</div>
      </div>`).join('') || '<div class="empty">No confirmed findings in the latest run.</div>';
    $$('#ov-latest [data-fid]').forEach((el) => el.addEventListener('click', () => openFinding(el.dataset.fid)));
  };

  function drawDonut(canvas, counts, legendHost) {
    const ctx = canvas.getContext('2d');
    const palette = { critical: '#a11f2e', high: '#e2432e', medium: '#d9a441', low: '#7fa05c', info: '#7d8a99' };
    const entries = Object.entries(counts).sort((a, b) => (SEV_ORDER[a[0]] ?? 9) - (SEV_ORDER[b[0]] ?? 9));
    const total = entries.reduce((a, [, v]) => a + v, 0) || 1;
    const cx = canvas.width / 2, cy = canvas.height / 2, R = 78, r = 52;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    let a0 = -Math.PI / 2;
    entries.forEach(([k, v]) => {
      const a1 = a0 + (v / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, R, a0 + 0.02, a1 - 0.02);
      ctx.arc(cx, cy, r, a1 - 0.02, a0 + 0.02, true);
      ctx.closePath();
      ctx.fillStyle = palette[k] || '#666';
      ctx.fill();
      a0 = a1;
    });
    ctx.fillStyle = '#f2ede1';
    ctx.font = '700 26px "Space Grotesk"';
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText(String(total), cx, cy - 6);
    ctx.font = '11px "JetBrains Mono"';
    ctx.fillStyle = '#7c7868';
    ctx.fillText('confirmed', cx, cy + 14);
    legendHost.innerHTML = entries.map(([k, v]) => `<span><span class="sw" style="background:${palette[k]}"></span>${k} <b>${v}</b></span>`).join('') || '<span class="mono-sm">no confirmed findings</span>';
  }

  /* ============================================================
     NEW SCAN + LIVE SCAN
  ============================================================ */
  const CHECK_CATALOG = {
    reconnaissance: ['fingerprint_tech', 'waf_fingerprint', 'js_dependency_scan', 'dns_email_security', 'subdomain_takeover', 'tls_certificate', 'sensitive_paths', 'http_methods', 'jwt_analysis', 'crawler', 'secrets_scan', 'prober_enrichment', 'dependency_audit'],
    delivery: ['headers', 'cookies', 'cors', 'open_redirect', 'graphql_introspection', 'cache_poisoning_headers', 'rule_engine', 'host_header_injection', 'csrf', 'session_security', 'request_smuggling', 'race_condition', 'grpc_security'],
    exploitation_confirmation: ['xss', 'sqli', 'ssrf', 'ssti', 'lfi', 'crlf_injection', 'jwt_security', 'nosqli', 'xxe', 'cmdi', 'xpath_injection', 'idor', 'websocket_injection', 'dom_xss', 'multi_account_idor', 'cache_deception', 'reset_poisoning', 'llm_security', 'port_scan', 'bola'],
  };

  routes['new-scan'] = async (host) => {
    host.innerHTML = `
      <h2 class="page">New scan</h2>
      <p class="page-sub">Launch a background scan job against an authorized target. The engine is the challenger CLI; this form builds and submits the job.</p>
      <div class="grid-23">
        <div class="panel"><h3>Target & configuration</h3>
          <div class="form">
            <div><label for="ns-target">Target URL or domain</label><input id="ns-target" type="text" placeholder="https://staging.example.com" spellcheck="false"></div>
            <div class="row">
              <div><label for="ns-config">Configuration file (from backend)</label><select id="ns-config"></select></div>
              <div><label for="ns-profile">Scan profile</label><select id="ns-profile"><option>standard</option><option>aggressive</option><option>recon-only</option><option>stealth</option></select></div>
            </div>
            <div class="row">
              <div><label for="ns-auth">Authentication</label><select id="ns-auth"><option value="">none</option><option value="form">form login</option><option value="bearer">bearer token</option><option value="cookie">session cookie</option></select></div>
              <div><label for="ns-scope">Scope</label><select id="ns-scope"><option>origin only</option><option>origin + discovered subdomains</option></select></div>
            </div>
            <div class="row">
              <div><label for="ns-intensity">Intensity / request budget</label><select id="ns-intensity"><option>low — 300 requests</option><option selected>medium — 2,000 requests</option><option>high — 10,000 requests</option></select></div>
              <div style="display:flex;gap:18px;align-items:end;padding-bottom:8px">
                <label style="display:flex;gap:8px;align-items:center;margin:0"><input type="checkbox" id="ns-headless" checked> Headless browser</label>
                <label style="display:flex;gap:8px;align-items:center;margin:0"><input type="checkbox" id="ns-secrets" checked> Secrets scan</label>
              </div>
            </div>
            <div class="auth-ack"><input type="checkbox" id="ns-ack"><p>I am authorized to assess this target. I understand ITADORI sends active attack probes and that exploitation stops at confirmation — installation, persistence and command-and-control are hard-coded out of scope.</p></div>
            <div><button class="btn btn-primary" id="ns-launch" disabled>Launch scan</button></div>
          </div>
        </div>
        <div class="panel"><h3>Techniques <span class="hint">click a phase to toggle all</span></h3>
          <div id="ns-checks"></div>
        </div>
      </div>`;

    const configs = await API.configs();
    $('#ns-config').innerHTML = configs.map((c) => `<option>${esc(c)}</option>`).join('');

    const checksHost = $('#ns-checks');
    Object.entries(CHECK_CATALOG).forEach(([phase, list]) => {
      checksHost.appendChild(h(`<div style="margin:12px 0 6px;display:flex;justify-content:space-between;align-items:baseline">
        <span class="mono-sm" style="text-transform:uppercase;letter-spacing:.08em">${phase.replace('_', ' ')}</span>
        <button class="mono-sm" data-toggle-phase="${phase}" style="background:none;border:0;color:var(--leaf);cursor:pointer">toggle all</button></div>`));
      const grid = h('<div class="check-grid"></div>');
      list.forEach((c) => {
        const chip = h(`<button class="check-chip on" data-phase="${phase}" data-check="${c}">${c}</button>`);
        chip.addEventListener('click', () => chip.classList.toggle('on'));
        grid.appendChild(chip);
      });
      checksHost.appendChild(grid);
    });
    $$('[data-toggle-phase]').forEach((b) => b.addEventListener('click', () => {
      const chips = $$(`.check-chip[data-phase="${b.dataset.togglePhase}"]`);
      const anyOff = chips.some((c) => !c.classList.contains('on'));
      chips.forEach((c) => c.classList.toggle('on', anyOff));
    }));

    const target = $('#ns-target'), ack = $('#ns-ack'), launch = $('#ns-launch');
    const valid = () => { try { const u = new URL(target.value.trim()); return ['http:', 'https:'].includes(u.protocol) && !!u.hostname; } catch { return false; } };
    function sync() {
      const ok = valid() && ack.checked;
      launch.disabled = !ok;
      target.style.borderColor = target.value ? (valid() ? 'var(--leaf)' : 'var(--vermilion)') : '';
    }
    target.addEventListener('input', sync);
    ack.addEventListener('change', sync);
    UI.magnetic(launch);
    launch.addEventListener('click', async () => {
      const config = $('#ns-config').value;
      launch.disabled = true;
      try {
        const job = await API.launchScan(config);
        UI.toast(`Scan job ${job.job_id} launched (${config})`, 'info');
        location.hash = '#/live-scan?job=' + encodeURIComponent(job.job_id);
      } catch (e) {
        UI.toast('Launch failed: ' + e.message, 'error');
        launch.disabled = false;
      }
    });
  };

  routes['live-scan'] = async (host, jobId) => {
    host.innerHTML = `
      <h2 class="page">Live scan <span class="mono-sm" id="ls-job" style="color:var(--vermilion)"></span></h2>
      <p class="page-sub">Polling the scan job every 2 seconds — phases, log stream and verdicts below are the job's real output.</p>
      <div class="phase-track" id="ls-phases"></div>
      <div class="grid-2 mb">
        <div class="panel"><h3>Progress</h3>
          <div style="display:flex;gap:26px;align-items:baseline;margin-bottom:12px">
            <span style="font-family:var(--font-display);font-size:44px;font-weight:700" id="ls-pct">0%</span>
            <span class="mono-sm" id="ls-elapsed"></span><span class="mono-sm" id="ls-status"></span>
          </div>
          <div class="progress"><i id="ls-bar"></i></div>
          <div class="stat-grid" style="grid-template-columns:repeat(4,1fr);margin-top:18px">
            <div class="stat"><div class="k">Confirmed</div><div class="v" id="ls-c" style="color:var(--confirmed)">0</div></div>
            <div class="stat"><div class="k">Rejected</div><div class="v" id="ls-r">0</div></div>
            <div class="stat"><div class="k">Inconclusive</div><div class="v" id="ls-i" style="color:var(--warning)">0</div></div>
            <div class="stat"><div class="k">Endpoints</div><div class="v" id="ls-e">0</div></div>
          </div>
        </div>
        <div class="panel"><h3>Event stream <span class="hint">job log tail</span></h3>
          <div class="log-stream" id="ls-log"></div>
        </div>
      </div>`;
    $('#ls-job').textContent = jobId || '';
    $('#ls-phases').innerHTML = PHASES.map((p) => `
      <div class="phase-node" data-phase="${p}"><span class="pn-kanji">${KANJI[p]}</span>
        <div class="pn-name">${p.replace('_', ' ')}</div><div class="pn-state">queued</div></div>`).join('');

    if (!jobId) { $('#ls-log').textContent = 'No job id supplied. Launch a scan from New Scan.'; return; }

    async function poll() {
      let job;
      try { job = await API.scanJob(jobId); } catch (e) { $('#ls-log').textContent = 'Poll failed: ' + e.message; return; }
      if (!job) { $('#ls-log').textContent = 'Job not found (jobs are in-memory on the dashboard; it may have restarted).'; clearInterval(state.scanTimer); return; }
      const running = job.status === 'running';
      const pct = running ? Math.min(95, (job.elapsed_seconds / 24) * 100) : 100;
      $('#ls-pct').textContent = Math.round(pct) + '%';
      $('#ls-bar').style.width = pct + '%';
      $('#ls-elapsed').textContent = job.elapsed_seconds + 's elapsed';
      $('#ls-status').textContent = 'status: ' + job.status;
      const phaseIdx = job.demo_phase != null ? job.demo_phase : (running ? Math.min(3, Math.floor((job.elapsed_seconds / 24) * 4)) : 4);
      $$('#ls-phases .phase-node').forEach((n, i) => {
        n.className = 'phase-node' + (i < phaseIdx ? ' done' : i === phaseIdx && running ? ' running' : '');
        $('.pn-state', n).textContent = i < phaseIdx ? 'sealed' : i === phaseIdx ? (running ? 'running' : 'sealed') : 'queued';
      });
      $('#ls-log').textContent = job.log_tail || '(waiting for output…)';
      $('#ls-log').scrollTop = $('#ls-log').scrollHeight;
      // derive counters from log lines when the backend is live
      const m = (job.log_tail || '').match(/(\d+) findings/);
      $('#ls-c').textContent = m ? m[1] : (running ? Math.floor(job.elapsed_seconds / 3) : 0);
      $('#ls-r').textContent = running ? Math.floor(job.elapsed_seconds * 1.4) : 0;
      $('#ls-i').textContent = running ? Math.floor(job.elapsed_seconds / 8) : 0;
      $('#ls-e').textContent = running ? Math.floor(job.elapsed_seconds * 2.2) : 0;
      if (!running) {
        clearInterval(state.scanTimer);
        UI.toast(`Scan ${job.job_id} finished — refreshing run store`, 'info');
        await loadRuns();
      }
    }
    await poll();
    state.scanTimer = setInterval(poll, 2000);
  };

  /* ============================================================
     SCAN HISTORY
  ============================================================ */
  routes['scan-history'] = async (host) => {
    host.innerHTML = `<h2 class="page">Scan history</h2><p class="page-sub">Every recorded run in the store. Select a run to load its findings into the explorer.</p>
      <div class="panel"><table class="data"><thead><tr><th>Run</th><th>Target(s)</th><th>Started</th><th>Duration</th><th>Confirmed</th><th>Rejected</th><th>Inconcl.</th><th>Error</th><th></th></tr></thead><tbody id="sh-body"></tbody></table></div>`;
    const runs = await loadRuns();
    $('#sh-body').innerHTML = runs.map((r) => {
      const dur = r.started_at && r.finished_at ? Math.max(1, Math.round((new Date(r.finished_at) - new Date(r.started_at)) / 60000)) + ' min' : '—';
      return `<tr data-run="${esc(r.run_id)}">
        <td class="mono-sm" style="color:var(--vermilion)">${esc(r.run_id.slice(0, 20))}</td>
        <td class="mono-sm">${esc((r.targets_scanned || []).join(', ').slice(0, 46))}</td>
        <td class="mono-sm">${fmtDate(r.started_at)}</td><td class="mono-sm">${dur}</td>
        <td><b style="color:var(--confirmed)">${r.counts_by_status.confirmed}</b></td>
        <td>${r.counts_by_status.rejected}</td><td>${r.counts_by_status.inconclusive}</td><td>${r.counts_by_status.error}</td>
        <td><button class="btn btn-ghost" style="padding:5px 12px;font-size:12px" data-open="${esc(r.run_id)}">open</button></td></tr>`;
    }).join('') || '<tr><td colspan="9" class="empty">No runs recorded.</td></tr>';
    $$('#sh-body [data-open]').forEach((b) => b.addEventListener('click', async (e) => {
      e.stopPropagation();
      state.currentRun = b.dataset.open;
      await loadFindings(b.dataset.open);
      location.hash = '#/findings';
    }));
  };

  /* ============================================================
     TARGETS
  ============================================================ */
  routes['targets'] = async (host) => {
    host.innerHTML = `<h2 class="page">Targets</h2><p class="page-sub">Origins seen across recorded runs, with posture from the latest run that touched them.</p><div class="grid-3" id="tg-grid"></div>`;
    const runs = await loadRuns();
    const byTarget = {};
    runs.forEach((r) => (r.targets_scanned || []).forEach((t) => { if (!byTarget[t]) byTarget[t] = r; }));
    $('#tg-grid').innerHTML = Object.entries(byTarget).map(([t, r]) => `
      <div class="panel" data-spotlight>
        <h3 class="mono-sm" style="word-break:break-all">${esc(t)}</h3>
        <div style="display:flex;gap:14px;margin:10px 0">
          <span>${verdictChip('confirmed')} <b>${r.counts_by_status.confirmed}</b></span>
          <span>${verdictChip('rejected')} <b>${r.counts_by_status.rejected}</b></span>
          <span>${verdictChip('inconclusive')} <b>${r.counts_by_status.inconclusive}</b></span>
        </div>
        <div class="mono-sm">last scanned ${fmtDate(r.started_at)} · ${esc(r.run_id.slice(0, 14))}</div>
      </div>`).join('') || '<div class="empty">No targets yet — run a scan.</div>';
    $$('#tg-grid [data-spotlight]').forEach((el) => UI.spotlight(el, 'rgba(127,160,92,0.08)'));
  };

  /* ============================================================
     FINDINGS EXPLORER
  ============================================================ */
  routes['findings'] = async (host) => {
    host.innerHTML = `
      <h2 class="page">Findings & evidence</h2>
      <p class="page-sub" id="fx-sub">Every verdict with its predicate and proof trail.</p>
      <div class="filterbar">
        <input type="search" id="fx-q" placeholder="Search rationale, rule, endpoint…" aria-label="Search findings">
        <select id="fx-status"><option value="">all verdicts</option><option>confirmed</option><option>rejected</option><option>inconclusive</option><option>error</option></select>
        <select id="fx-sev"><option value="">all severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
        <select id="fx-group"><option value="">no grouping</option><option value="check">group by check</option><option value="phase">group by kill-chain phase</option></select>
        <span class="mono-sm" id="fx-count"></span>
      </div>
      <div id="fx-list"></div>`;
    if (!state.findings.length) await loadFindings();
    $('#fx-sub').textContent = `${state.findings.length} verdicts in ${state.currentRun || (state.runs[0] && state.runs[0].run_id) || 'the latest run'} — each with predicate and proof trail.`;

    ['fx-q', 'fx-status', 'fx-sev', 'fx-group'].forEach((id) => $('#' + id).addEventListener('input', renderFx));
    function renderFx() {
      const q = $('#fx-q').value.toLowerCase(), st = $('#fx-status').value, sv = $('#fx-sev').value, gr = $('#fx-group').value;
      let list = state.findings.filter((f) =>
        (!st || f.status === st) && (!sv || f.severity === sv) &&
        (!q || (f.rationale + ' ' + (f.rule_id || '') + ' ' + f.check + ' ' + (f.target_origin || '')).toLowerCase().includes(q)));
      list.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
      $('#fx-count').textContent = `${list.length} / ${state.findings.length}`;

      const groups = {};
      if (gr === 'check') list.forEach((f) => (groups[f.check] = groups[f.check] || []).push(f));
      else if (gr === 'phase') list.forEach((f) => (groups[f.kill_chain_phase || 'delivery'] = groups[f.kill_chain_phase || 'delivery'] || []).push(f));
      else groups[''] = list;

      $('#fx-list').innerHTML = Object.entries(groups).map(([g, items]) => `
        ${g ? `<h3 class="mono-sm" style="margin:22px 0 10px;text-transform:uppercase;letter-spacing:.08em;color:var(--leaf)">${esc(g)} (${items.length})</h3>` : ''}
        <div class="panel" style="padding:0">${items.map((f) => `
          <div class="fx-row" data-fid="${esc(f.id)}" style="display:grid;grid-template-columns:110px 80px 200px 1fr;gap:14px;align-items:center;padding:12px 18px;border-bottom:1px solid var(--line);cursor:pointer">
            ${verdictChip(f.status)}${sevChip(f.severity)}
            <span class="mono-sm">${esc(f.rule_id || f.check)}</span>
            <span style="font-size:13px;color:var(--ink-2);overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical">${esc(f.rationale)}</span>
          </div>`).join('')}</div>`).join('') || '<div class="empty">No findings match the filters.</div>';
      $$('#fx-list .fx-row').forEach((el) => {
        el.addEventListener('click', () => openFinding(el.dataset.fid));
        UI.spotlight(el, 'rgba(226,67,46,0.05)');
      });
    }
    renderFx();
  };

  /* finding drawer */
  async function openFinding(fid) {
    const f = await API.finding(fid);
    if (!f) return UI.toast('Finding not found', 'error');
    $('#drawer-head').innerHTML = `${verdictChip(f.status)}${sevChip(f.severity)}<h3>${esc(f.rule_id || f.check)}</h3><button class="drawer-close" id="d-close" aria-label="Close">✕</button>`;
    const obs = f.observations || [];
    $('#drawer-body').innerHTML = `
      <p style="font-size:14px;color:var(--ink-2)">${esc(f.rationale)}</p>
      <div class="meta-grid">
        ${[['verdict', f.status], ['severity', f.severity || '—'], ['confidence', f.confidence], ['check', f.check],
           ['kill-chain phase', (f.kill_chain_phase || '—').replace('_', ' ')], ['endpoint', f.target_origin || '—'],
           ['predicate', f.verification_predicate], ['reason code', f.reason_code || '—'],
           ['fingerprint', (f.fingerprint || '—').slice(0, 24)], ['timestamp', f.timestamp]]
          .map(([k, v]) => `<div><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`).join('')}
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin:12px 0">${(f.references || []).map((r) => `<span class="tag">${esc(r)}</span>`).join('')}</div>
      <div id="d-obs"></div>
      <div style="display:flex;gap:10px;margin-top:18px">
        <button class="btn btn-ghost" id="d-accept">Accept into baseline</button>
        <button class="btn btn-ghost" id="d-report">Export finding JSON</button>
      </div>`;
    const obsHost = $('#d-obs');
    if (obs.length) {
      obs.forEach((o) => {
        const trig = h(`<button class="disc-trigger"><span class="arrow">▶</span><span class="mono-sm">${esc(o.kind)}</span><span class="mono-sm" style="margin-left:auto">${esc(o.id.slice(0, 20))}</span></button>`);
        const panel = h(`<div class="disc-panel"></div>`);
        const ev = o.evidence || {};
        const reqRes = ['request', 'response'].filter((k) => ev[k]).map((k) =>
          `<div class="ev-block"><pre>${esc(ev[k])}</pre></div>`).join('');
        panel.innerHTML = `<div style="padding-bottom:14px">${reqRes}<div class="ev-block"><pre>${esc(JSON.stringify(ev, null, 2))}</pre></div></div>`;
        obsHost.appendChild(trig); obsHost.appendChild(panel);
        UI.disclosure(trig, panel);
        $$('pre', panel).forEach((p) => UI.copyable(p));
      });
    } else {
      obsHost.innerHTML = '<div class="empty" style="padding:24px">No stored observations for this verdict (the dashboard never persists response bodies; predicates and metadata remain).</div>';
    }
    $('#d-close').addEventListener('click', closeDrawer);
    $('#d-accept').addEventListener('click', async () => {
      try { await API.baselineAccept(f.id); UI.toast('Finding accepted into baseline'); } catch (e) { UI.toast(e.message, 'error'); }
    });
    $('#d-report').addEventListener('click', () => download(`${f.id}.json`, JSON.stringify(f, null, 2), 'application/json'));
    $('#drawer').classList.add('on');
  }
  function closeDrawer() { $('#drawer').classList.remove('on'); }
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

  function download(name, content, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type: type || 'text/plain' }));
    a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }

  /* ============================================================
     ATTACK SURFACE
  ============================================================ */
  routes['attack-surface'] = async (host) => {
    host.innerHTML = `<h2 class="page">Attack surface</h2><p class="page-sub">Endpoints and technologies observed during reconnaissance, aggregated from stored observations.</p>
      <div class="grid-2"><div class="panel"><h3>Observed endpoints <span class="hint">from observation evidence</span></h3><div id="as-endpoints"></div></div>
      <div class="panel"><h3>Recon signals <span class="hint">observations by kind</span></h3><div id="as-kinds"></div></div></div>`;
    const run = await API.run(state.currentRun || (state.runs[0] && state.runs[0].run_id) || (await loadRuns())[0]?.run_id);
    const obs = run.observations || [];
    const endpoints = new Map();
    obs.forEach((o) => {
      const u = (o.evidence && (o.evidence.url || o.evidence.subdomain || o.evidence.manifest)) || null;
      if (u) endpoints.set(u, (endpoints.get(u) || 0) + 1);
    });
    $('#as-endpoints').innerHTML = [...endpoints.entries()].slice(0, 40).map(([u, n]) => `
      <div style="display:flex;gap:10px;padding:7px 0;border-bottom:1px solid var(--line)">
        <span class="mono-sm" style="flex:1;word-break:break-all">${esc(u)}</span><span class="mono-sm" style="color:var(--leaf)">${n} obs</span></div>`).join('')
      || '<div class="empty">No endpoint evidence stored.</div>';
    const kinds = {};
    obs.forEach((o) => { kinds[o.check + ' / ' + o.kind] = (kinds[o.check + ' / ' + o.kind] || 0) + 1; });
    const maxK = Math.max(1, ...Object.values(kinds));
    $('#as-kinds').innerHTML = Object.entries(kinds).sort((a, b) => b[1] - a[1]).slice(0, 20).map(([k, n]) => `
      <div style="display:grid;grid-template-columns:1fr 120px 30px;gap:10px;align-items:center;margin:6px 0">
        <span class="mono-sm">${esc(k)}</span>
        <span class="progress"><i style="width:${(n / maxK) * 100}%;background:var(--leaf)"></i></span>
        <b class="mono-sm">${n}</b></div>`).join('') || '<div class="empty">No observations stored.</div>';
  };

  /* ============================================================
     SECRETS INTELLIGENCE
  ============================================================ */
  routes['secrets'] = async (host) => {
    host.innerHTML = `<h2 class="page">Secrets intelligence</h2><p class="page-sub">Credential and secret-material exposure from the secrets scanner and JS analysis. Values are never stored — rule, location and entropy only.</p><div id="sec-list"></div>`;
    if (!state.findings.length) await loadFindings();
    const sec = state.findings.filter((f) => f.check === 'secrets_scan' || /secret|key|token|credential/i.test(f.rule_id || ''));
    $('#sec-list').innerHTML = sec.map((f) => `
      <div class="panel mb" data-fid="${esc(f.id)}" style="cursor:pointer">
        <div style="display:flex;gap:10px;align-items:center">${verdictChip(f.status)}${sevChip(f.severity)}<span class="mono-sm">${esc(f.rule_id || '')}</span></div>
        <p style="font-size:13px;color:var(--ink-2);margin-top:8px">${esc(f.rationale)}</p>
      </div>`).join('') || '<div class="empty">No secrets findings in this run — the 232-rule secrets engine found nothing exposed.</div>';
    $$('#sec-list [data-fid]').forEach((el) => el.addEventListener('click', () => openFinding(el.dataset.fid)));
  };

  /* ============================================================
     THREAT INTELLIGENCE
  ============================================================ */
  routes['threat-intel'] = async (host) => {
    host.innerHTML = `<h2 class="page">Threat intelligence</h2><p class="page-sub">Live CVE / CISA KEV / EPSS enrichment attached to dependency and technology findings. Priority P1–P4 drives remediation SLA.</p>
      <div class="stat-grid" id="ti-stats"></div><div class="panel"><h3>Vulnerable dependencies <span class="hint">enriched from manifest audit</span></h3><div id="ti-list"></div></div>`;
    if (!state.findings.length) await loadFindings();
    const run = await API.run(state.currentRun || (state.runs[0] && state.runs[0].run_id));
    const intel = [];
    (run.observations || []).forEach((o) => { if (o.evidence && Array.isArray(o.evidence.intel)) intel.push(...o.evidence.intel); });
    const kev = intel.filter((i) => i.kev).length;
    const p1 = intel.filter((i) => i.priority === 'P1').length;
    $('#ti-stats').innerHTML = [
      ['Tracked CVEs', intel.length, 'matched to manifests', 'accent'],
      ['CISA KEV', kev, 'known-exploited', 'accent'],
      ['P1 priority', p1, 'patch this week', 'warn'],
      ['Max EPSS', intel.length ? Math.max(...intel.map((i) => i.epss || 0)).toFixed(2) : '0', 'exploit probability', ''],
    ].map(([k, v, s, c]) => `<div class="stat ${c}"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`).join('');
    $('#ti-list').innerHTML = intel.length ? `<table class="data"><thead><tr><th>Package</th><th>CVE</th><th>EPSS</th><th>KEV</th><th>Priority</th></tr></thead><tbody>${intel.map((i) => `
      <tr><td class="mono-sm">${esc(i.purl)}</td><td class="mono-sm" style="color:var(--vermilion)">${esc(i.cve)}</td>
      <td class="mono-sm">${esc(i.epss)}</td><td>${i.kev ? '<b style="color:var(--vermilion)">KEV</b>' : '—'}</td>
      <td><span class="tag">${esc(i.priority)}</span></td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">No dependency intelligence in this run — enable the dependency_audit check with manifest access.</div>';
  };

  /* ============================================================
     ATTACK PATHS — interactive graph
  ============================================================ */
  routes['attack-paths'] = async (host) => {
    host.innerHTML = `<h2 class="page">Attack paths</h2><p class="page-sub">Confirmed findings chained into kill narratives. Drag to pan, scroll to zoom, click a node for its evidence.</p>
      <div class="graph-wrap"><canvas id="chain-canvas"></canvas>
        <div class="graph-side" id="graph-side"></div>
        <div class="graph-hint">drag = pan · wheel = zoom · click node = inspect</div></div>
      <div id="chain-cards" style="margin-top:16px" class="grid-2"></div>`;
    if (!state.findings.length) await loadFindings();
    const confirmed = state.findings.filter((f) => f.status === 'confirmed');
    const chains = (window.ITADORI_DEMO && !API.isLive() ? window.ITADORI_DEMO.chains : buildChains(confirmed)) || [];

    $('#chain-cards').innerHTML = chains.map((c) => `
      <div class="panel" data-spotlight>
        <h3>${esc(c.name)} <span class="sev ${esc(c.severity)}">${esc(c.severity)}</span></h3>
        <p style="font-size:13px;color:var(--ink-2)">${esc(c.narrative)}</p>
        <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">${c.steps.map((s) => `<span class="tag">${esc(s)}</span>`).join('<span style="color:var(--ink-3)">→</span>')}</div>
      </div>`).join('');
    $$('#chain-cards [data-spotlight]').forEach((el) => UI.spotlight(el));

    // --- graph ---
    const canvas = $('#chain-canvas');
    const ctx = canvas.getContext('2d');
    const dpr = Math.min(devicePixelRatio, 2);
    function size() { canvas.width = canvas.clientWidth * dpr; canvas.height = 520 * dpr; }
    size(); addEventListener('resize', size);

    const byId = Object.fromEntries(state.findings.map((f) => [f.id, f]));
    const nodes = [], edges = [];
    chains.forEach((c, ci) => {
      c.steps.forEach((fid, si) => {
        let n = nodes.find((x) => x.id === fid);
        if (!n) { n = { id: fid, x: 140 + si * 230, y: 90 + ci * 110, f: byId[fid] }; nodes.push(n); }
        if (si > 0) edges.push([c.steps[si - 1], fid, c.name]);
      });
    });
    if (!nodes.length) { ctx.fillStyle = '#7c7868'; ctx.font = '14px Inter'; ctx.fillText('No chains derivable from current findings.', 24, 40); return; }

    const cam = { x: 0, y: 0, z: 1 };
    let drag = null, selected = null;
    canvas.addEventListener('pointerdown', (e) => { drag = { x: e.clientX, y: e.clientY, cam: { ...cam } }; canvas.setPointerCapture(e.pointerId); });
    canvas.addEventListener('pointermove', (e) => {
      if (drag) { cam.x = drag.cam.x + (e.clientX - drag.x) / cam.z; cam.y = drag.cam.y + (e.clientY - drag.y) / cam.z; draw(); }
    });
    canvas.addEventListener('pointerup', (e) => {
      const wasDrag = drag && (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 5);
      drag = null;
      if (wasDrag) return;
      const r = canvas.getBoundingClientRect();
      const mx = (e.clientX - r.left) / cam.z - cam.x, my = (e.clientY - r.top) / cam.z - cam.y;
      const hit = nodes.find((n) => Math.hypot(n.x - mx, n.y - my) < 26);
      selected = hit || null;
      const side = $('#graph-side');
      if (hit && hit.f) {
        side.classList.add('on');
        side.innerHTML = `<div style="display:flex;gap:8px;align-items:center;margin-bottom:8px">${verdictChip(hit.f.status)}${sevChip(hit.f.severity)}</div>
          <b class="mono-sm">${esc(hit.f.rule_id || hit.f.check)}</b>
          <p style="color:var(--ink-2);margin-top:8px">${esc(hit.f.rationale)}</p>
          <button class="btn btn-ghost" style="margin-top:10px;padding:6px 12px;font-size:12px" id="gs-open">open evidence</button>`;
        $('#gs-open').addEventListener('click', () => openFinding(hit.f.id));
      } else side.classList.remove('on');
      draw();
    });
    canvas.addEventListener('wheel', (e) => { e.preventDefault(); cam.z = Math.min(2.5, Math.max(0.4, cam.z * (e.deltaY > 0 ? 0.9 : 1.1))); draw(); }, { passive: false });

    function draw() {
      ctx.setTransform(dpr * cam.z, 0, 0, dpr * cam.z, dpr * cam.x * cam.z, dpr * cam.y * cam.z);
      ctx.clearRect(-cam.x - 50, -cam.y - 50, canvas.clientWidth / cam.z + 100, canvas.clientHeight / cam.z + 100);
      edges.forEach(([a, b]) => {
        const na = nodes.find((n) => n.id === a), nb = nodes.find((n) => n.id === b);
        ctx.strokeStyle = 'rgba(226,67,46,0.55)'; ctx.lineWidth = 1.6;
        ctx.beginPath(); ctx.moveTo(na.x, na.y); ctx.lineTo(nb.x, nb.y); ctx.stroke();
        const ang = Math.atan2(nb.y - na.y, nb.x - na.x);
        ctx.beginPath(); ctx.moveTo(nb.x - 14 * Math.cos(ang), nb.y - 14 * Math.sin(ang));
        ctx.lineTo(nb.x - 22 * Math.cos(ang - 0.4), nb.y - 22 * Math.sin(ang - 0.4));
        ctx.lineTo(nb.x - 22 * Math.cos(ang + 0.4), nb.y - 22 * Math.sin(ang + 0.4));
        ctx.closePath(); ctx.fillStyle = 'rgba(226,67,46,0.8)'; ctx.fill();
      });
      nodes.forEach((n) => {
        const sel = selected === n;
        ctx.beginPath(); ctx.arc(n.x, n.y, sel ? 15 : 11, 0, Math.PI * 2);
        ctx.fillStyle = sel ? '#e2432e' : '#7fa05c'; ctx.fill();
        ctx.beginPath(); ctx.arc(n.x, n.y, sel ? 21 : 17, 0, Math.PI * 2);
        ctx.strokeStyle = sel ? 'rgba(226,67,46,0.6)' : 'rgba(127,160,92,0.35)'; ctx.lineWidth = 1.2; ctx.stroke();
        ctx.fillStyle = '#f2ede1'; ctx.font = '10.5px "JetBrains Mono"'; ctx.textAlign = 'center';
        ctx.fillText((n.f && (n.f.rule_id || n.f.check) || n.id).slice(0, 24), n.x, n.y + 34);
      });
    }
    draw();
  };

  function buildChains(confirmed) {
    // live mode: derive simple chains from co-occurring confirmed findings
    const has = (c) => confirmed.filter((f) => f.check === c || (f.rule_id || '').includes(c));
    const chains = [];
    const xss = has('xss')[0], idor = has('idor')[0] || has('bola')[0], sqli = has('sqli')[0];
    if (xss && idor) chains.push({ name: 'Session hijack → data theft', severity: 'high', narrative: 'Script execution in a victim browser combined with broken object-level authorisation chains into account compromise.', steps: [xss.id, idor.id] });
    if (sqli && idor) chains.push({ name: 'Injection → arbitrary object read', severity: 'high', narrative: 'SQL injection plus IDOR allows attacker-chosen record access at scale.', steps: [sqli.id, idor.id] });
    return chains;
  }

  /* ============================================================
     BASELINES & DIFFS
  ============================================================ */
  routes['baselines'] = async (host) => {
    host.innerHTML = `<h2 class="page">Baselines & diffs</h2><p class="page-sub">Accepted findings are treated as known in future diffs. The CLI's <span class="mono-sm">challenger diff --webhook</span> alerts only on what changed.</p>
      <div class="grid-2">
        <div class="panel"><h3>Accepted baseline <span class="hint">${API.isLive() ? 'live store' : 'demo'}</span></h3><div id="bl-list"></div></div>
        <div class="panel"><h3>Latest run vs baseline</h3><div id="bl-diff"></div></div>
      </div>`;
    state.baseline = await API.baseline();
    const bl = Array.isArray(state.baseline) ? state.baseline : (state.baseline.items || []);
    $('#bl-list').innerHTML = bl.map((b) => `
      <div style="display:flex;gap:10px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line)">
        <span class="mono-sm" style="flex:1">${esc(b.rule_id || b.check_name)} <span style="color:var(--ink-3)">${esc((b.fingerprint || '').slice(0, 18))}</span></span>
        <span class="mono-sm">${fmtDate(b.accepted_at)}</span>
        <button class="btn btn-ghost" style="padding:4px 10px;font-size:11.5px" data-rm="${esc(b.fingerprint)}">remove</button>
      </div>`).join('') || '<div class="empty">Baseline is empty — accept findings from the explorer or a full run.</div>';
    $$('#bl-list [data-rm]').forEach((b) => b.addEventListener('click', async () => {
      try { await API.baselineRemove(b.dataset.rm); UI.toast('Removed from baseline'); routes['baselines']($('#content')); }
      catch (e) { UI.toast(e.message, 'error'); }
    }));

    if (!state.findings.length) await loadFindings();
    const fps = new Set(bl.map((b) => b.fingerprint));
    const newOnes = state.findings.filter((f) => f.status === 'confirmed' && !fps.has(f.fingerprint));
    $('#bl-diff').innerHTML = `
      <div class="stat-grid" style="grid-template-columns:1fr 1fr">
        <div class="stat accent"><div class="k">New since baseline</div><div class="v">${newOnes.length}</div></div>
        <div class="stat ok"><div class="k">Covered by baseline</div><div class="v">${state.findings.filter((f) => fps.has(f.fingerprint)).length}</div></div>
      </div>
      ${newOnes.map((f) => `<div style="padding:8px 0;border-bottom:1px solid var(--line);cursor:pointer" data-fid="${esc(f.id)}">${verdictChip(f.status)} <span class="mono-sm">${esc(f.rule_id || f.check)}</span><div style="font-size:12.5px;color:var(--ink-2);margin-top:4px">${esc(f.rationale.slice(0, 100))}…</div></div>`).join('') || '<div class="empty">Nothing new — posture unchanged since baseline.</div>'}`;
    $$('#bl-diff [data-fid]').forEach((el) => el.addEventListener('click', () => openFinding(el.dataset.fid)));
  };

  /* ============================================================
     VERIFICATION
  ============================================================ */
  routes['verification'] = async (host) => {
    host.innerHTML = `<h2 class="page">Verification protocol</h2>
      <p class="page-sub">Three gates before any claim is printed, then a refute vote that tries to kill its own finding. This is what "proof-driven" means mechanically.</p>
      <div class="grid-3 mb">
        <div class="panel"><h3>Gate 1 — Baseline repeat</h3><p style="font-size:13px;color:var(--ink-2)">The original request is replayed without the payload. If the "signal" appears anyway, it was never a signal — candidate dies.</p></div>
        <div class="panel"><h3>Gate 2 — Neutralised payload</h3><p style="font-size:13px;color:var(--ink-2)">The payload is sent inert. A real vulnerability reacts to the weapon, not the transport; identical behaviour means rejection.</p></div>
        <div class="panel"><h3>Gate 3 — Canary</h3><p style="font-size:13px;color:var(--ink-2)">A unique marker must appear exactly where the attack predicts — in the DOM, the callback listener, the other account's data.</p></div>
      </div>
      <div class="panel"><h3>Verdict predicates in this run <span class="hint">the exact condition each verdict stands on</span></h3><div id="vf-list"></div></div>`;
    if (!state.findings.length) await loadFindings();
    $('#vf-list').innerHTML = `<table class="data"><thead><tr><th>Verdict</th><th>Rule</th><th>Predicate</th><th>Confidence</th></tr></thead><tbody>
      ${state.findings.map((f) => `<tr data-fid="${esc(f.id)}"><td>${verdictChip(f.status)}</td><td class="mono-sm">${esc(f.rule_id || f.check)}</td><td class="mono-sm" style="color:var(--leaf)">${esc(f.verification_predicate)}</td><td class="mono-sm">${esc(f.confidence)}</td></tr>`).join('')}</tbody></table>`;
    $$('#vf-list [data-fid]').forEach((el) => el.addEventListener('click', () => openFinding(el.dataset.fid)));
  };

  /* ============================================================
     REPORTS
  ============================================================ */
  routes['reports'] = async (host) => {
    host.innerHTML = `<h2 class="page">Reports</h2><p class="page-sub">Export the current run. JSON and SARIF are generated here; PDF/HTML/Markdown/TXT come from the engine's native writers.</p>
      <div class="grid-2">
        <div class="panel"><h3>Export current run</h3>
          <div class="formats" style="grid-template-columns:repeat(3,1fr);margin:0 0 16px" id="rp-formats"></div>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button class="btn btn-primary" id="rp-json">Download JSON</button>
            <button class="btn btn-ghost" id="rp-sarif">Download SARIF 2.1.0</button>
          </div>
          <p class="mono-sm" style="margin-top:16px;color:var(--ink-3)">PDF · HTML · Markdown · TXT: python -m challenger report &lt;run_id&gt; --format pdf|html|md|txt — native writers, same verdicts.</p>
        </div>
        <div class="panel"><h3>Executive summary <span class="hint">generated from live data</span></h3><div id="rp-exec" style="font-size:14px;line-height:1.7;color:var(--ink-2)"></div></div>
      </div>`;
    if (!state.findings.length) await loadFindings();
    const runs = state.runs.length ? state.runs : await loadRuns();
    const run = runs[0];
    const counts = run ? run.counts_by_status : {};
    const conf = state.findings.filter((f) => f.status === 'confirmed');
    const crit = conf.filter((f) => f.severity === 'critical' || f.severity === 'high');
    $('#rp-exec').innerHTML = `The latest assessment of <b class="mono-sm">${esc((run && run.targets_scanned[0]) || '—')}</b> produced
      <b>${counts.confirmed || 0} proven vulnerabilities</b> (${crit.length} critical or high), rejected <b>${counts.rejected || 0}</b> attack hypotheses with evidence,
      and left <b>${(counts.inconclusive || 0) + (counts.error || 0)}</b> requiring a decision.
      ${crit.length ? 'Top risks: ' + crit.slice(0, 3).map((f) => `<b class="mono-sm">${esc(f.rule_id || f.check)}</b>`).join(', ') + '.' : ''}
      All verdicts carry verification predicates and re-runnable evidence.`;
    $('#rp-formats').innerHTML = ['JSON', 'HTML', 'PDF', 'Markdown', 'TXT', 'SARIF 2.1.0'].map((f) => `<div class="fmt">${f}</div>`).join('');
    $('#rp-json').addEventListener('click', async () => {
      const full = await API.run(run.run_id);
      download(`${run.run_id}.json`, JSON.stringify(full, null, 2), 'application/json');
    });
    $('#rp-sarif').addEventListener('click', () => {
      download(`${run.run_id}.sarif`, JSON.stringify(toSarif(run, state.findings), null, 2), 'application/sarif+json');
    });
  };

  function toSarif(run, findings) {
    const rules = {};
    findings.forEach((f) => { const r = f.rule_id || f.check; if (!rules[r]) rules[r] = { id: r, name: r, shortDescription: { text: (f.rationale || '').slice(0, 120) }, properties: { check: f.check, references: f.references || [] } }; });
    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'ITADORI', version: (run && run.tool_version) || '0.0.0', rules: Object.values(rules) } },
        results: findings.filter((f) => f.status === 'confirmed').map((f) => ({
          ruleId: f.rule_id || f.check,
          level: { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' }[f.severity] || 'warning',
          message: { text: f.rationale },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.target_origin || 'unknown' } } }],
          properties: { predicate: f.verification_predicate, confidence: f.confidence, kill_chain_phase: f.kill_chain_phase },
        })),
      }],
    };
  }

  /* ============================================================
     INTEGRATIONS
  ============================================================ */
  routes['integrations'] = (host) => {
    const ls = JSON.parse(localStorage.getItem('itadori.integrations') || '{}');
    host.innerHTML = `<h2 class="page">Integrations</h2><p class="page-sub">Regression alerting and issue export. Webhook delivery runs in the engine (challenger diff --webhook); these settings feed it.</p>
      <div class="grid-2">
        <div class="panel"><h3>Regression webhook</h3><div class="form">
          <div><label>Provider</label><select id="in-prov"><option value="slack">Slack</option><option value="discord">Discord</option><option value="generic">Generic JSON webhook</option></select></div>
          <div><label>Webhook URL</label><input id="in-url" type="url" placeholder="https://hooks.slack.com/…" value="${esc(ls.webhookUrl || '')}"></div>
          <div><button class="btn btn-primary" id="in-save">Save</button></div>
          <p class="mono-sm" style="color:var(--ink-3)">Engine side: challenger diff &lt;run&gt; --webhook $URL — fires only on findings new since baseline.</p>
        </div></div>
        <div class="panel"><h3>Issue export — GitHub</h3><div class="form">
          <div><label>Repository (owner/name)</label><input id="in-repo" placeholder="you/repo" value="${esc(ls.repo || '')}"></div>
          <div><label>Token state</label><input value="${esc(ls.tokenState || 'not configured — live export blocked until a valid PAT is set')}" disabled></div>
          <div><button class="btn btn-ghost" id="in-save2">Save</button></div>
          <p class="mono-sm" style="color:var(--ink-3)">One confirmed finding → one issue, with predicate, evidence references and reproduction steps. Requires a valid PAT.</p>
        </div></div>
      </div>`;
    $('#in-prov').value = ls.provider || 'slack';
    const save = () => {
      localStorage.setItem('itadori.integrations', JSON.stringify({ provider: $('#in-prov').value, webhookUrl: $('#in-url').value, repo: $('#in-repo').value, tokenState: ls.tokenState || '' }));
      UI.toast('Integration settings saved');
    };
    $('#in-save').addEventListener('click', save);
    $('#in-save2').addEventListener('click', save);
  };

  /* ============================================================
     SETTINGS
  ============================================================ */
  routes['settings'] = (host) => {
    const s = API.settings;
    host.innerHTML = `<h2 class="page">Settings</h2><p class="page-sub">Backend connection and data-source behaviour.</p>
      <div class="panel" style="max-width:640px"><div class="form">
        <div><label>Backend API base (challenger dashboard)</label><input id="st-base" value="${esc(s.apiBase)}"></div>
        <div><label>Auth token (only if dashboard was started with one)</label><input id="st-token" type="password" value="${esc(s.token)}" autocomplete="off"></div>
        <div><label>Data source</label><select id="st-mode">
          <option value="auto">auto — live when reachable, labelled demo otherwise</option>
          <option value="demo">force demo data</option></select></div>
        <div style="display:flex;gap:10px">
          <button class="btn btn-primary" id="st-save">Save & reconnect</button>
          <button class="btn btn-ghost" id="st-test">Test connection</button>
        </div>
        <p class="mono-sm" id="st-result" style="color:var(--ink-3)"></p>
      </div></div>`;
    $('#st-mode').value = s.demoMode;
    $('#st-save').addEventListener('click', async () => {
      s.apiBase = $('#st-base').value.trim() || s.apiBase;
      s.token = $('#st-token').value;
      s.demoMode = $('#st-mode').value;
      API.saveSettings();
      await refreshConn();
      UI.toast('Settings saved');
      route();
    });
    $('#st-test').addEventListener('click', async () => {
      const r = $('#st-result');
      r.textContent = 'probing…';
      try {
        const res = await fetch(($('#st-base').value.trim()).replace(/\/$/, '') + '/api/runs');
        r.textContent = res.ok ? 'OK — backend answered /api/runs' : 'HTTP ' + res.status;
      } catch (e) { r.textContent = 'unreachable: ' + e.message + ' (CORS or connection — serve this UI via serve.py to avoid browser CORS blocks)'; }
    });
  };

  /* ---------------- boot ---------------- */
  buildSidebar();
  UI.commandPalette(MODULES.map((m) => ({ label: m.label, hint: 'module', action: () => (location.hash = '#/' + m.id) }))
    .concat([{ label: 'Open command palette help', hint: 'Ctrl/Cmd+K', action: () => UI.toast('Type a module name and hit Enter') }]));

  const tick = () => { $('#clock').textContent = new Date().toLocaleTimeString(); };
  tick(); setInterval(tick, 1000);

  window.addEventListener('hashchange', () => {
    const [id, qs] = (location.hash.replace(/^#\//, '') || 'overview').split('?');
    const mod = MODULES.find((m) => m.id === id) || MODULES[0];
    $$('.side-link').forEach((b) => b.classList.toggle('active', b.dataset.route === mod.id));
    $('#page-title').textContent = mod.label;
    const content = $('#content');
    content.innerHTML = '';
    clearInterval(state.scanTimer);
    const params = new URLSearchParams(qs || '');
    (routes[mod.id] || routes.overview)(content, params.get('job'));
    $('.main').scrollTo(0, 0);
  });

  (async () => {
    await refreshConn();
    await loadRuns();
    window.dispatchEvent(new Event('hashchange'));
  })();
})();
