/* ITADORI live bridge — challenger dashboard API -> shared data globals.
 *
 * ES-module port of itadori-ui/assets/api.js. Same contract:
 * fetches the latest run + findings and MUTATES RUN/FINDINGS IN PLACE,
 * then dispatches the document event 'itadori:data'. Pages listen for it.
 * Offline -> pages keep the bundled demo dataset and badge it as such.
 */
import { RUN, FINDINGS, PHASES } from './data.js';

const LS = 'itadori.api.base';
// Served via vite dev proxy -> same-origin '' hits /api (no CORS).
const AUTO = location.protocol.indexOf('http') === 0 ? '' : 'http://127.0.0.1:8000';
const base = (localStorage.getItem(LS) != null ? localStorage.getItem(LS) : AUTO).replace(/\/+$/, '');

const PHASE_OF = {};
(PHASES[0].checks || []).forEach((c) => { PHASE_OF[c] = 'recon'; });
(PHASES[2].checks || []).forEach((c) => { PHASE_OF[c] = 'delivery'; });
(PHASES[3].checks || []).forEach((c) => { PHASE_OF[c] = 'confirm'; });

async function get(path) {
  const r = await fetch(base + path, { headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error(path + ' -> HTTP ' + r.status);
  return r.json();
}
async function post(path, body) {
  const r = await fetch(base + path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Challenger-Client': 'challenger-dashboard',
    },
    body: JSON.stringify(body || {}),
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
    _live: true,
  };
}

function fmtEvidence(obs) {
  const lines = [];
  (obs || []).forEach((o) => {
    lines.push('▸ ' + (o.kind || 'observation'));
    const ev = o.evidence || {};
    Object.keys(ev).forEach((k) => {
      let s = typeof ev[k] === 'string' ? ev[k] : JSON.stringify(ev[k]);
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
    const d = await get('/api/finding/' + encodeURIComponent(f.id));
    if (d.verification_predicate) f.pred = d.verification_predicate;
    f.ev = fmtEvidence(d.observations);
  } catch (e) {
    f.ev = 'evidence fetch failed: ' + e.message;
  }
  return f.ev;
}

const API = {
  live: false,
  base,
  run: null,
  counts: null,
  error: null,
  get,
  post,
  evidence,
  configs: () => get('/api/configs').then((d) => d.configs || []),
  launch: (config) => post('/api/scan', { config }),
  // forge a config from the entered target + armed techniques (vite scan-forge), then launch it
  launchCustom: (target, checks, limits) =>
    post('/api/scan-custom', { target, checks, limits }),
  // the other four weapons, run as UI-side jobs by the vite middleware
  launchRepoScan: (payload) => post('/api/repo-scan', payload),
  launchGitScan: (payload) => post('/api/git-scan', payload),
  launchApkScan: (payload) => post('/api/apk-scan', payload),
  launchDesktopScan: (payload) => post('/api/desktop-scan', payload),
  launchDeepScan: (payload) => post('/api/deep-scan', payload),
  launchRuntimeScan: (payload) => post('/api/runtime-scan', payload),
  launchIpaScan: (payload) => post('/api/ipa-scan', payload),
  launchEmuScan: (payload) => post('/api/emu-scan', payload),
  launchRevScan: (payload) => post('/api/rev-scan', payload),
  launchMission: (payload) => post('/api/mission', payload),
  uiJob: (id) => get('/api/ui-job/' + encodeURIComponent(id)),
  abortUiJob: (id) => post('/api/ui-job/' + encodeURIComponent(id) + '/abort'),
  job: (id) => get('/api/scan/' + encodeURIComponent(id)),
  jobs: () => get('/api/scans').then((d) => d.jobs || []),
  latestRun: async () => {
    const runs = (await get('/api/runs')).runs || [];
    return runs[0] || null;
  },
  findingsOf: async (runId) =>
    (await get('/api/run/' + encodeURIComponent(runId) + '/findings')).findings || [],
  ready: null,
};
window.ItadoriAPI = API;

API.ready = (async () => {
  try {
    const latest = await API.latestRun();
    if (!latest) throw new Error('dashboard reachable but no runs stored yet');
    const findings = await API.findingsOf(latest.run_id);
    const counts = latest.counts || latest.counts_by_status || {};
    API.live = true;
    API.run = latest;
    API.counts = counts;

    // mutate the design globals IN PLACE
    RUN.id = latest.run_id;
    let targets = latest.targets_scanned;
    if (typeof targets === 'string') { try { targets = JSON.parse(targets); } catch (_) { targets = []; } }
    if (Array.isArray(targets) && targets.length) RUN.target = targets[0];
    if (latest.started_at) RUN.when = latest.started_at;
    if (counts.confirmed != null) RUN.stats.confirmed = counts.confirmed;
    if (counts.rejected != null) RUN.stats.rejected = counts.rejected;
    RUN.stats.inconclusive = (counts.inconclusive || 0) + (counts.candidate || 0);
    if (counts.error != null) RUN.stats.errors = counts.error;

    FINDINGS.length = 0;
    findings.map(mapFinding).forEach((f) => { FINDINGS.push(f); });
  } catch (e) {
    API.live = false;
    API.error = e.message;
  }
  document.dispatchEvent(new CustomEvent('itadori:data'));
  if (window.ItadoriRerender) window.ItadoriRerender();
})();

export default API;
