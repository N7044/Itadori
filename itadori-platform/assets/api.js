/* ITADORI API client.
   Talks to the real challenger dashboard JSON API (python -m challenger dashboard,
   default http://127.0.0.1:8000). When the backend is unreachable the client
   falls back to the bundled DEMO dataset — every screen that renders demo data
   is visibly labelled, per the platform's no-fabricated-results rule.

   Endpoints consumed (read):  /api/runs, /api/run/<id>, /api/run/<id>/findings,
   /api/finding/<id>, /api/baseline, /api/configs, /api/scans, /api/scan/<job>
   Endpoints consumed (mutate): /api/scan, /api/baseline/accept,
   /api/baseline/accept-run, /api/baseline/remove  (require X-Challenger-Client header)
*/

(function () {
  'use strict';

  const LS_KEY = 'itadori.settings';
  // Served over http (via serve.py) → same-origin /api proxy avoids CORS entirely.
  // Opened from file:// → aim at the dashboard directly (usually CORS-blocked;
  // the demo fallback then applies and is labelled as such).
  const DEFAULT_BASE = location.protocol.startsWith('http') ? '' : 'http://127.0.0.1:8000';
  const settings = Object.assign(
    { apiBase: DEFAULT_BASE, demoMode: 'auto', token: '' },
    JSON.parse(localStorage.getItem(LS_KEY) || '{}')
  );
  function saveSettings() { localStorage.setItem(LS_KEY, JSON.stringify(settings)); }

  let backendLive = null; // null unknown, true/false after probe

  async function raw(path, opts = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    if (settings.token) headers['X-Challenger-Token'] = settings.token;
    const res = await fetch(settings.apiBase.replace(/\/$/, '') + path, { ...opts, headers });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function mutate(path, body) {
    return raw(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Challenger-Client': 'challenger-dashboard' },
      body: JSON.stringify(body),
    });
  }

  async function probe() {
    if (settings.demoMode === 'demo') { backendLive = false; return false; }
    try {
      await raw('/api/runs');
      backendLive = true;
    } catch {
      backendLive = false;
    }
    return backendLive;
  }

  function isLive() { return backendLive === true && settings.demoMode !== 'demo'; }

  /* Public API — each method returns real data when live, demo data otherwise. */
  const api = {
    settings, saveSettings, probe, isLive,

    async runs() {
      if (await probe()) return raw('/api/runs');
      return structuredClone(window.ITADORI_DEMO.runs);
    },
    async run(runId) {
      if (isLive()) return raw('/api/run/' + encodeURIComponent(runId));
      return structuredClone(window.ITADORI_DEMO.runDetail);
    },
    async findings(runId, status) {
      if (isLive()) {
        const q = status ? `?status=${encodeURIComponent(status)}` : '';
        return raw(`/api/run/${encodeURIComponent(runId)}/findings${q}`);
      }
      const all = structuredClone(window.ITADORI_DEMO.findings);
      return status ? all.filter((f) => f.status === status) : all;
    },
    async finding(id) {
      if (isLive()) return raw('/api/finding/' + encodeURIComponent(id));
      const f = structuredClone(window.ITADORI_DEMO.findings.find((x) => x.id === id));
      if (f) f.observations = structuredClone(window.ITADORI_DEMO.observations.filter((o) => f.observation_ids.includes(o.id)));
      return f;
    },
    async baseline() {
      if (isLive()) return raw('/api/baseline');
      return structuredClone(window.ITADORI_DEMO.baseline);
    },
    async configs() {
      if (isLive()) return raw('/api/configs');
      return structuredClone(window.ITADORI_DEMO.configs);
    },
    async scans() {
      if (isLive()) return raw('/api/scans');
      return [];
    },
    async scanJob(jobId) {
      if (isLive()) return raw('/api/scan/' + encodeURIComponent(jobId));
      return window.ITADORI_DEMO_SCAN ? window.ITADORI_DEMO_SCAN.describe(jobId) : null;
    },
    async launchScan(config) {
      if (isLive()) return mutate('/api/scan', { config });
      return window.ITADORI_DEMO_SCAN.start(config);
    },
    async baselineAccept(findingId) {
      if (isLive()) return mutate('/api/baseline/accept', { finding_id: findingId });
      return { ok: true, demo: true };
    },
    async baselineAcceptRun(runId) {
      if (isLive()) return mutate('/api/baseline/accept-run', { run_id: runId });
      return { ok: true, demo: true };
    },
    async baselineRemove(fingerprint) {
      if (isLive()) return mutate('/api/baseline/remove', { fingerprint });
      return { ok: true, demo: true };
    },
  };

  window.ITADORI_API = api;
})();
