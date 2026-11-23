/* ITADORI live bridge — challenger dashboard API -> page globals.
 *
 * Design data (PHASES, FEATURES, SCAN_LOG, CHAIN, mock FINDINGS) ships in
 * data.js. When the challenger dashboard is reachable this client replaces
 * RUN/FINDINGS contents IN PLACE with the latest real run, so every render
 * reference in the pages updates without touching their markup.
 * Offline -> pages keep the bundled demo dataset and badge it as such.
 */
(function () {
  'use strict';

  var LS = 'itadori.api.base';
  // Served via serve.py -> same-origin '' hits the /api proxy (no CORS).
  // Opened from file:// -> aim straight at the dashboard.
  var AUTO = location.protocol.indexOf('http') === 0 ? '' : 'http://127.0.0.1:8000';
  var base = (localStorage.getItem(LS) != null ? localStorage.getItem(LS) : AUTO).replace(/\/+$/, '');

  var PHASE_OF = {};
  (PHASES[0].checks || []).forEach(function (c) { PHASE_OF[c] = 'recon'; });
  (PHASES[2].checks || []).forEach(function (c) { PHASE_OF[c] = 'delivery'; });
  (PHASES[3].checks || []).forEach(function (c) { PHASE_OF[c] = 'confirm'; });

  async function get(path) {
    var r = await fetch(base + path, { headers: { 'Accept': 'application/json' } });
    if (!r.ok) throw new Error(path + ' -> HTTP ' + r.status);
    return r.json();
  }
  async function post(path, body) {
    var r = await fetch(base + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Challenger-Client': 'challenger-dashboard'
      },
      body: JSON.stringify(body || {})
    });
    if (!r.ok) throw new Error(path + ' -> HTTP ' + r.status);
    return r.json();
  }

  function mapFinding(f) {
    return {
      id: f.id,
      status: f.status,
      sev: f.severity || 'none',
      check: f.check,
      phase: f.kill_chain_phase || PHASE_OF[f.check] || 'confirm',
      t: f.rationale || f.rule_id || f.check,
      d: (f.rule_id || f.check) + ' · ' + (f.confidence || 'medium') + ' confidence' +
         // target_url (full probed URL, backend schema v4) beats bare origin
         (f.target_url ? ' · ' + f.target_url : (f.target_origin ? ' · ' + f.target_origin : '')),
      pred: f.verification_predicate || '—',
      url: f.target_url || f.target_origin || null,
      ev: null,            // lazy: fetched from /api/finding/<id> on first open
      chain: null,
      _live: true
    };
  }

  function fmtEvidence(obs) {
    var lines = [];
    (obs || []).forEach(function (o) {
      lines.push('▸ ' + (o.kind || 'observation'));
      var ev = o.evidence || {};
      Object.keys(ev).forEach(function (k) {
        var s = typeof ev[k] === 'string' ? ev[k] : JSON.stringify(ev[k]);
        if (s.length > 240) s = s.slice(0, 240) + '…';
        lines.push('  ' + k + ': ' + s);
      });
    });
    return lines.join('\n') || 'no observations stored for this finding';
  }

  async function evidence(f) {
    if (f.ev) return f.ev;
    if (!f._live) return f.ev || '';
    try {
      var d = await get('/api/finding/' + encodeURIComponent(f.id));
      if (d.verification_predicate) f.pred = d.verification_predicate;
      f.ev = fmtEvidence(d.observations);
    } catch (e) {
      f.ev = 'evidence fetch failed: ' + e.message;
    }
    return f.ev;
  }

  var API = {
    live: false,
    base: base,
    run: null,
    counts: null,
    error: null,
    get: get,
    post: post,
    evidence: evidence,
    configs: function () { return get('/api/configs').then(function (d) { return d.configs || []; }); },
    launch: function (config) { return post('/api/scan', { config: config }); },
    // forge a config from the entered target + armed techniques (serve.py), then launch it
    launchCustom: function (target, checks) { return post('/api/scan-custom', { target: target, checks: checks }); },
    job: function (id) { return get('/api/scan/' + encodeURIComponent(id)); },
    jobs: function () { return get('/api/scans').then(function (d) { return d.jobs || []; }); },
    latestRun: async function () {
      var runs = (await get('/api/runs')).runs || [];
      return runs[0] || null;
    },
    findingsOf: async function (runId) {
      return (await get('/api/run/' + encodeURIComponent(runId) + '/findings')).findings || [];
    },
    ready: null
  };
  window.ItadoriAPI = API;

  API.ready = (async function () {
    try {
      var latest = await API.latestRun();
      if (!latest) throw new Error('dashboard reachable but no runs stored yet');
      var findings = await API.findingsOf(latest.run_id);
      var counts = latest.counts || latest.counts_by_status || {};
      API.live = true;
      API.run = latest;
      API.counts = counts;

      // mutate the design globals IN PLACE
      RUN.id = latest.run_id;
      var targets = latest.targets_scanned;
      if (typeof targets === 'string') { try { targets = JSON.parse(targets); } catch (_) { targets = []; } }
      if (Array.isArray(targets) && targets.length) RUN.target = targets[0];
      if (latest.started_at) RUN.when = latest.started_at;
      if (counts.confirmed != null) RUN.stats.confirmed = counts.confirmed;
      if (counts.rejected != null) RUN.stats.rejected = counts.rejected;
      RUN.stats.inconclusive = (counts.inconclusive || 0) + (counts.candidate || 0);
      if (counts.error != null) RUN.stats.errors = counts.error;

      FINDINGS.length = 0;
      findings.map(mapFinding).forEach(function (f) { FINDINGS.push(f); });
    } catch (e) {
      API.live = false;
      API.error = e.message;
    }
    document.dispatchEvent(new CustomEvent('itadori:data'));
    if (window.ItadoriRerender) window.ItadoriRerender();
  })();
})();
