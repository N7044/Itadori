/* ITADORI live bridge — challenger dashboard API -> shared data globals.
 *
 * Fetches runs + findings from the challenger dashboard API, mutates RUN and
 * FINDINGS in place, and dispatches the document event 'itadori:data'.
 * Offline -> pages keep the bundled demo dataset and badge it as such.
 */
import { RUN, FINDINGS, PHASES } from './data.js';

const LS = 'itadori.api.base';
const TOKEN_KEY = 'itadori.auth.token';
const JOB_MAP_KEY = 'itadori.runJobs';
// Served via vite dev proxy -> same-origin '' hits /api (no CORS).
const AUTO = location.protocol.indexOf('http') === 0 ? '' : 'http://127.0.0.1:8000';
const base = (localStorage.getItem(LS) != null ? localStorage.getItem(LS) : AUTO).replace(/\/+$/, '');

// Bootstrap ?token= from URL into sessionStorage and strip it from the address bar.
(() => {
  try {
    const u = new URL(location.href);
    const t = u.searchParams.get('token');
    if (t) {
      sessionStorage.setItem(TOKEN_KEY, t);
      u.searchParams.delete('token');
      history.replaceState(null, '', u.pathname + u.search + u.hash);
    }
  } catch { /* ignore */ }
})();

function getToken() {
  try { return sessionStorage.getItem(TOKEN_KEY) || ''; }
  catch { return ''; }
}
function setToken(t) {
  try {
    if (t) sessionStorage.setItem(TOKEN_KEY, String(t).trim());
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch { /* ignore */ }
}
function authHeaders(extra) {
  const h = { ...(extra || {}) };
  const t = getToken();
  if (t) {
    h['X-Challenger-Token'] = t;
    h['Authorization'] = `Bearer ${t}`;
  }
  return h;
}
function withToken(url) {
  const t = getToken();
  if (!t) return url;
  const sep = url.includes('?') ? '&' : '?';
  return `${url}${sep}token=${encodeURIComponent(t)}`;
}

const PHASE_OF = {};
(PHASES[0].checks || []).forEach((c) => { PHASE_OF[c] = 'recon'; });
(PHASES[2].checks || []).forEach((c) => { PHASE_OF[c] = 'delivery'; });
(PHASES[3].checks || []).forEach((c) => { PHASE_OF[c] = 'confirm'; });

async function get(path) {
  const r = await fetch(base + path, {
    credentials: 'same-origin',
    headers: authHeaders({ Accept: 'application/json' }),
  });
  if (!r.ok) {
    let detail = '';
    let payload = null;
    try {
      const d = await r.json();
      payload = d;
      if (d && d.error) detail = ': ' + d.error;
    } catch (_) { /* ignore */ }
    const err = new Error(path + ' -> HTTP ' + r.status + detail);
    err.status = r.status;
    err.payload = payload;
    throw err;
  }
  return r.json();
}
async function post(path, body) {
  const r = await fetch(base + path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: authHeaders({
      'Content-Type': 'application/json',
      'X-Challenger-Client': 'challenger-dashboard',
    }),
    body: JSON.stringify(body || {}),
  });
  if (!r.ok) {
    let detail = '';
    let payload = null;
    try {
      const d = await r.json();
      payload = d;
      if (d && d.error) detail = ': ' + d.error;
    } catch (_) { /* ignore non-JSON error body */ }
    const err = new Error(path + ' -> HTTP ' + r.status + detail);
    err.status = r.status;
    err.payload = payload;
    throw err;
  }
  return r.json();
}
async function uploadFile(file) {
  const r = await fetch(
    base + '/api/upload?filename=' + encodeURIComponent(file.name || 'artifact.bin'),
    {
      method: 'POST',
      credentials: 'same-origin',
      headers: authHeaders({
        'Content-Type': 'application/octet-stream',
        'X-Challenger-Client': 'challenger-dashboard',
      }),
      body: file,
    }
  );
  if (!r.ok) {
    let detail = '';
    try {
      const d = await r.json();
      if (d && d.error) detail = ': ' + d.error;
    } catch (_) { /* ignore */ }
    const err = new Error('/api/upload -> HTTP ' + r.status + detail);
    err.status = r.status;
    throw err;
  }
  return r.json();
}

function formatDuration(startedAt, finishedAt) {
  if (!startedAt || !finishedAt) return '—';
  const t0 = Date.parse(startedAt);
  const t1 = Date.parse(finishedAt);
  if (!Number.isFinite(t0) || !Number.isFinite(t1) || t1 < t0) return '—';
  const totalSec = Math.round((t1 - t0) / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}m ${s}s`;
}

function parseTargets(raw) {
  if (Array.isArray(raw)) return raw;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (_) {
      return raw ? [raw] : [];
    }
  }
  return [];
}

function isTimingOnlyFinding(f, obsList) {
  const rid = f.rule_id || '';
  const rc = f.reason_code || '';
  if (rid === 'cmdi_time_based' || rid === 'sqli_time_based' || rid === 'request_smuggling_desync') return true;
  if (rc === 'cmdi_time_differential' || rc === 'sqli_time_differential' || rc === 'desync_timing_differential' || rc === 'timing_differential') return true;
  return (obsList || []).some((o) => o && (o.kind === 'cmdi_time_differential' || o.kind === 'sqli_time_differential' || o.kind === 'request_smuggling_desync'));
}

function isSeriallyReverifiedFinding(f, obsList) {
  const rat = String(f.rationale || '').toLowerCase();
  if (rat.includes('serial timing re-verification') || rat.includes('serially re-verified')) return true;
  return (obsList || []).some((o) => o && o.evidence && o.evidence.serial_reverified === true);
}

function deriveExploitableByAnyone(f, obsList) {
  if (f.status !== 'confirmed') return false;
  if (f.auth_context !== 'unauthenticated') return false;
  const sev = String(f.severity || '').toLowerCase();
  if (sev !== 'high' && sev !== 'critical') return false;
  if (isTimingOnlyFinding(f, obsList) && !isSeriallyReverifiedFinding(f, obsList)) return false;
  return true;
}

function mapFinding(f, obsById) {
  const obsList = obsById && Array.isArray(f.observation_ids)
    ? f.observation_ids.map((id) => obsById.get(id)).filter(Boolean)
    : null;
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
    origin: f.target_origin || null,
    ruleId: f.rule_id || f.check,
    reasonCode: f.reason_code || null,
    confidence: f.confidence || 'medium',
    authContext: f.auth_context || null,
    exploitableByAnyone: deriveExploitableByAnyone(f, obsList),
    timestamp: f.timestamp || null,
    fingerprint: f.fingerprint || null,
    references: f.references || [],
    observationIds: f.observation_ids || [],
    ev: obsList ? fmtEvidence(obsList) : null, // lazy: fetched from /api/finding/<id> on first open unless pre-loaded
    chain: null,
    _live: true,
  };
}

function fmtEvidence(obs) {
  const lines = [];
  (obs || []).forEach((o) => {
    lines.push('▸ ' + (o.kind || 'observation') + (o.timestamp ? ' (' + o.timestamp + ')' : ''));
    const ev = o.evidence || {};
    Object.keys(ev).forEach((k) => {
      let s = typeof ev[k] === 'string' ? ev[k] : JSON.stringify(ev[k]);
      if (s.length > 400) s = s.slice(0, 400) + '…';
      lines.push('  ' + k + ': ' + s);
    });
  });
  return lines.join('\n') || 'no observations stored for this finding';
}

async function evidence(f) {
  if (f.ev) return f.ev;
  if (!f._live) return f.ev || '';
  if (f._evPromise) return f._evPromise;
  f._evPromise = (async () => {
    try {
      const d = await get('/api/finding/' + encodeURIComponent(f.id));
      if (d.verification_predicate) f.pred = d.verification_predicate;
      if (d.target_url || d.target_origin) f.url = d.target_url || d.target_origin;
      if (d.timestamp) f.timestamp = d.timestamp;
      if (d.references) f.references = d.references;
      if (d.fingerprint) f.fingerprint = d.fingerprint;
      if (d.reason_code) f.reasonCode = d.reason_code;
      f.ev = fmtEvidence(d.observations);
    } catch (e) {
      f.ev = 'evidence fetch failed: ' + e.message;
    } finally {
      delete f._evPromise;
    }
    return f.ev;
  })();
  return f._evPromise;
}

async function ensureAllEvidence(list) {
  const targets = (list || []).filter((f) => f && f._live && !f.ev);
  const batchSize = 6;
  for (let i = 0; i < targets.length; i += batchSize) {
    await Promise.all(targets.slice(i, i + batchSize).map((f) => evidence(f)));
  }
}

function readJobMap() {
  try {
    return JSON.parse(sessionStorage.getItem(JOB_MAP_KEY) || '{}');
  } catch (_) {
    return {};
  }
}

function rememberJob(runId, jobId) {
  if (!runId || !jobId) return;
  try {
    const map = readJobMap();
    map[runId] = jobId;
    sessionStorage.setItem(JOB_MAP_KEY, JSON.stringify(map));
  } catch (_) { /* ignore storage restrictions */ }
}

function jobForRun(runId) {
  if (!runId) return null;
  const map = readJobMap();
  return map[runId] || null;
}

const SIDE_WEAPON_RE = /^(source-scan|mobile-scan|binary-scan|repo-scan|git-scan|apk-scan|desktop-scan|deep-scan|runtime-scan|ipa-scan|emu-scan|rev-scan|mission)-/i;

function formatSeconds(sec) {
  const n = Number(sec);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 60) return `${Math.round(n * 10) / 10}s`;
  const m = Math.floor(n / 60);
  const s = Math.round(n % 60);
  return `${m}m ${s}s`;
}

function fmtSideEvidence(f) {
  const lines = [];
  const filePath = f.file || f.path;
  if (filePath) lines.push(`file: ${filePath}${f.line ? ':' + f.line : ''}`);
  if (f.package) {
    lines.push(`package: ${f.package}${f.version ? '==' + f.version : ''}`);
    if (f.vuln_id) lines.push(`vuln: ${f.vuln_id}${Array.isArray(f.aliases) && f.aliases.length ? ' (' + f.aliases.join(', ') + ')' : ''}`);
    if (Array.isArray(f.fixed_versions) && f.fixed_versions.length) lines.push(`fixed in: ${f.fixed_versions.join(', ')}`);
  }
  if (f.commit) lines.push(`commit: ${f.commit}`);
  if (Array.isArray(f.commits) && f.commits.length) lines.push(`commits (${f.commits.length}): ${f.commits.slice(0, 10).join(', ')}`);
  if (f.cwe) lines.push(`cwe: ${f.cwe}`);
  if (f.group_id) lines.push(`group_id: ${f.group_id}`);
  if (f.reachability) lines.push(`reachability: ${f.reachability}`);
  if (f.origin && typeof f.origin === 'object') {
    const o = f.origin;
    const origParts = [o.unit, o.address, o.source_fidelity].filter(Boolean);
    if (origParts.length) lines.push(`recovered unit: ${origParts.join(' · ')}`);
    if (o.original_source_hint) lines.push(`original hint: ${o.original_source_hint}`);
  }
  if (f.sha256) lines.push(`sha256: ${f.sha256}`);
  if (f.entropy != null) lines.push(`entropy: ${f.entropy}`);
  if (f.context_excerpt) lines.push(`excerpt:\n${f.context_excerpt}`);
  else if (f.excerpt) lines.push(`excerpt:\n${f.excerpt}`);
  if (!lines.length) {
    lines.push(JSON.stringify(f, null, 2));
  }
  return lines.join('\n');
}

function applySideWeaponReport(reportJson, fallbackId) {
  const reportId = reportJson.report_id || reportJson.run_id || fallbackId || 'side-report';
  const reportTarget = reportJson.target || reportJson.repo || null;
  const rawFindings = Array.isArray(reportJson.findings) ? reportJson.findings : [];
  const mapped = rawFindings.map((f, idx) => {
    const id = f.id || `${reportId}-${String(idx + 1).padStart(3, '0')}`;
    const status = f.status || (f.confirmed ? 'confirmed' : 'candidate');
    const rule = f.rule || f.rule_id || f.vuln_id || f.kind || reportJson.tool || 'static';
    const filePath = f.file || f.path;
    const loc = filePath
      ? `${filePath}${f.line ? ':' + f.line : ''}`
      : (f.location || f.endpoint || f.url || null);
    const title = f.description || f.title || (f.package ? `${f.package}==${f.version || '?'} (${f.vuln_id || 'CVE'})` : (f.rule_id ? `${f.rule_id} in ${filePath || 'git history'}` : rule));
    const refs = [];
    if (f.cwe) refs.push(f.cwe);
    if (f.vuln_id) refs.push(f.vuln_id);
    if (Array.isArray(f.aliases)) refs.push(...f.aliases);
    return {
      id,
      status,
      sev: f.severity || 'medium',
      check: f.kind || reportJson.tool || (f.commits ? 'git-secret' : 'static'),
      phase: status === 'confirmed' ? 'confirm' : 'recon',
      t: title,
      d: [rule, (f.confidence || 'medium') + ' confidence', loc].filter(Boolean).join(' · '),
      pred: f.verification_predicate || (f.kind === 'secret' || f.commits
        ? 'secret_pattern_matched (candidate — verify & rotate)'
        : 'static_rule_matched (candidate — review code/dependency)'),
      url: loc || reportTarget || null,
      origin: reportTarget || null,
      ruleId: rule,
      reasonCode: f.kind || (f.commits ? 'git_history' : null),
      confidence: f.confidence || 'medium',
      timestamp: f.timestamp || reportJson.started_at || null,
      fingerprint: f.sha256 || null,
      groupId: f.group_id || null,
      reachability: f.reachability || null,
      recoveryOrigin: (f.origin && typeof f.origin === 'object') ? f.origin : null,
      references: refs,
      observationIds: [],
      ev: fmtSideEvidence(f),
      chain: null,
      _live: true,
    };
  });

  const counts = { confirmed: 0, rejected: 0, inconclusive: 0, candidate: 0, error: 0 };
  let p1 = 0;
  mapped.forEach((f) => {
    if (counts[f.status] != null) counts[f.status]++;
    else counts.candidate++;
    if (f.sev === 'critical' || f.sev === 'high') p1++;
  });

  const stats = reportJson.stats || {};
  RUN.id = reportId;
  RUN.targets = reportTarget ? [reportTarget] : [];
  if (reportTarget) RUN.target = reportTarget;
  RUN.when = reportJson.started_at || (reportJson.ref ? `ref: ${reportJson.ref}` : 'static scan');
  RUN.startedAt = reportJson.started_at || null;
  RUN.finishedAt = reportJson.finished_at || null;
  RUN.duration = stats.duration_seconds != null ? formatSeconds(stats.duration_seconds) : '—';
  RUN.checks = stats.files_scanned || stats.sink_rules || stats.blades_planned || reportJson.rules_loaded || reportJson.commits_scanned || mapped.length || 0;
  RUN.checksWithFindings = null;
  RUN.checkCoverage = null;
  RUN.recoveryCoverage = reportJson.recovery_coverage || null;
  RUN.executesSample = Boolean(reportJson.executes_sample);
  RUN.executionWarning = reportJson.execution_warning || null;
  RUN.warnings = [];
  if (RUN.recoveryCoverage && !RUN.recoveryCoverage.complete_enough_for_clean_verdict) {
    RUN.warnings.push({
      error_class: 'IncompleteRecovery',
      url: reportTarget || reportId,
      message: (RUN.recoveryCoverage.coverage_warnings || []).join('; ') || 'INCOMPLETE COVERAGE — DO NOT TREAT AS CLEAN',
    });
  }
  RUN.toolVersion = reportJson.tool || (reportJson.commits_scanned != null ? 'challenger-git-scan' : null);
  RUN.isSideWeapon = true;
  RUN.limitations = Array.isArray(reportJson.notes) && reportJson.notes.length
    ? reportJson.notes
    : ['Static / candidate analysis report — review findings before treating as confirmed exploitation.'];
  RUN.configSummary = stats;

  RUN.stats.confirmed = counts.confirmed;
  RUN.stats.rejected = counts.rejected;
  RUN.stats.inconclusive = counts.inconclusive + counts.candidate;
  RUN.stats.candidate = counts.candidate;
  RUN.stats.errors = counts.error;
  RUN.stats.p1 = p1;
  RUN.stats.total = mapped.length;

  FINDINGS.length = 0;
  mapped.forEach((f) => { FINDINGS.push(f); });

  API.live = true;
  API.connected = true;
  API.run = reportJson;
  API.counts = counts;
  API.error = null;

  document.dispatchEvent(new CustomEvent('itadori:data'));
  if (window.ItadoriRerender) window.ItadoriRerender();
}

function applyRunData(runObj, findingsList, observationsList) {
  let obsById = null;
  if (Array.isArray(observationsList)) {
    obsById = new Map();
    observationsList.forEach((o) => {
      if (o && o.id && !obsById.has(o.id)) obsById.set(o.id, o);
    });
  }
  const attackChains = Array.isArray(runObj.kill_chain?.attack_chains)
    ? runObj.kill_chain.attack_chains
    : [];
  const chainByFindingId = new Map();
  attackChains.forEach((chain) => {
    const label = chain.name || chain.chain_id;
    (chain.steps || []).forEach((step) => {
      (step.finding_ids || []).forEach((fid) => {
        if (fid && !chainByFindingId.has(fid)) chainByFindingId.set(fid, label);
      });
    });
  });

  const seenIds = new Set();
  const mapped = (findingsList || []).map((f, idx) => {
    const item = mapFinding(f, obsById);
    if (seenIds.has(item.id)) item.id = `${item.id}~${idx}`;
    seenIds.add(item.id);
    if (!item.chain && chainByFindingId.has(item.id)) {
      item.chain = chainByFindingId.get(item.id);
    }
    return item;
  });
  const counts = {
    confirmed: 0,
    rejected: 0,
    inconclusive: 0,
    candidate: 0,
    error: 0,
  };
  let p1 = 0;
  const uniqueChecks = new Set();

  mapped.forEach((f) => {
    if (counts[f.status] != null) counts[f.status]++;
    else counts.inconclusive++;
    if (f.check) uniqueChecks.add(f.check);
    if (f.status === 'confirmed' && (f.sev === 'critical' || f.sev === 'high')) p1++;
  });

  const summaryCounts = runObj.counts || runObj.counts_by_status || {};
  const targets = parseTargets(runObj.targets_scanned);
  const cfg = runObj.config_summary || {};
  const enabledChecks = Array.isArray(cfg.enabled_checks)
    ? cfg.enabled_checks.length
    : (typeof cfg.checks_enabled === 'number' ? cfg.checks_enabled : null);

  RUN.id = runObj.run_id || RUN.id;
  RUN.targets = targets;
  if (targets.length) RUN.target = targets[0];
  RUN.when = runObj.started_at || RUN.when;
  RUN.startedAt = runObj.started_at || null;
  RUN.finishedAt = runObj.finished_at || null;
  RUN.duration = formatDuration(runObj.started_at, runObj.finished_at);
  RUN.checks = enabledChecks != null ? enabledChecks : (uniqueChecks.size || mapped.length || 0);
  RUN.checksWithFindings = uniqueChecks.size;
  RUN.checkCoverage = cfg.check_coverage || null;
  RUN.warnings = Array.isArray(cfg.warnings) ? cfg.warnings : [];
  RUN.toolVersion = runObj.tool_version || null;
  RUN.limitations = Array.isArray(runObj.limitations) ? runObj.limitations : [];
  RUN.configSummary = cfg;
  RUN.attackChains = attackChains;
  RUN.enrichment = runObj.enrichment || null;
  RUN.isSideWeapon = false;

  RUN.stats.confirmed = summaryCounts.confirmed ?? counts.confirmed;
  RUN.stats.rejected = summaryCounts.rejected ?? counts.rejected;
  RUN.stats.inconclusive =
    (summaryCounts.inconclusive ?? counts.inconclusive) +
    (summaryCounts.candidate ?? counts.candidate);
  RUN.stats.candidate = summaryCounts.candidate ?? counts.candidate;
  RUN.stats.errors = summaryCounts.error ?? counts.error;
  RUN.stats.p1 = p1;
  RUN.stats.total = mapped.length;

  FINDINGS.length = 0;
  mapped.forEach((f) => { FINDINGS.push(f); });

  API.live = true;
  API.connected = true;
  API.run = runObj;
  API.counts = {
    confirmed: RUN.stats.confirmed,
    rejected: RUN.stats.rejected,
    inconclusive: summaryCounts.inconclusive ?? counts.inconclusive,
    candidate: RUN.stats.candidate,
    error: RUN.stats.errors,
  };
  API.error = null;

  document.dispatchEvent(new CustomEvent('itadori:data'));
  if (window.ItadoriRerender) window.ItadoriRerender();
}

const API = {
  connected: false,
  live: false,
  authRequired: false,
  user: null,
  capabilities: {
    hosted: false,
    allow_local_paths: true,
    runtime_scan_enabled: true,
    max_upload_bytes: 100 * 1024 * 1024,
    auth_required: false,
  },
  base,
  run: null,
  counts: null,
  error: null,
  get,
  post,
  uploadFile,
  getToken,
  setToken,
  authHeaders,
  withToken,
  isAdmin: () => API.user?.role === 'admin',
  login: async (username, password) => {
    const res = await post('/api/login', { username, password });
    if (res && res.token) setToken(res.token);
    if (res && res.user) API.user = res.user;
    API.authRequired = false;
    await API.refresh();
    return res;
  },
  logout: async () => {
    try { await post('/api/logout', {}); } catch (_) { /* ignore */ }
    setToken('');
    API.user = null;
    await API.refresh();
  },
  adminOverview: () => get('/api/admin/overview'),
  adminUsers: () => get('/api/admin/users'),
  adminJobLog: (id) => get('/api/admin/job-log/' + encodeURIComponent(id)),
  adminCreateUser: (payload) => post('/api/admin/users', payload),
  adminUpdateUser: (payload) => post('/api/admin/users/update', payload),
  adminDeleteUser: (username) => post('/api/admin/users/delete', { username }),
  adminIssueToken: (payload) => post('/api/admin/tokens', payload),
  adminRevokeToken: (token_id) => post('/api/admin/tokens/revoke', { token_id }),
  adminCleanup: (target) => post('/api/admin/cleanup', { target }),
  adminAbortScanJob: (id) => post('/api/admin/scan-job/' + encodeURIComponent(id) + '/abort'),
  adminRemoveBaseline: (fingerprint) => post('/api/baseline/remove', { fingerprint }),
  evidence,
  ensureAllEvidence,
  mapFinding,
  rememberJob,
  jobForRun,
  formatDuration,
  configs: () => get('/api/configs').then((d) => d.configs || []),
  fetchCapabilities: () => get('/api/capabilities').then((c) => { API.capabilities = c; if (c?.user) API.user = c.user; return c; }),
  launch: (config) => post('/api/scan', { config }),
  // forge a config from the entered target + armed techniques (vite scan-forge), then launch it
  launchCustom: (target, checks, limits) =>
    post('/api/scan-custom', { target, checks, limits }),
  // the other weapons, run as UI-side jobs by the vite middleware
  launchSourceScan: (payload) => post('/api/source-scan', payload),
  launchMobileScan: (payload) => post('/api/mobile-scan', payload),
  launchBinaryScan: (payload) => post('/api/binary-scan', payload),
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
  uiReport: (id, fmt = 'json') => get('/api/ui-report/' + encodeURIComponent(id) + '?format=' + encodeURIComponent(fmt)),
  abortUiJob: (id) => post('/api/ui-job/' + encodeURIComponent(id) + '/abort'),
  job: (id) => get('/api/scan/' + encodeURIComponent(id)),
  jobs: () => get('/api/scans').then((d) => d.jobs || []),
  latestRun: async () => {
    const runs = (await get('/api/runs')).runs || [];
    return runs[0] || null;
  },
  runMeta: (runId) => get('/api/run/' + encodeURIComponent(runId)),
  findingsOf: async (runId) =>
    (await get('/api/run/' + encodeURIComponent(runId) + '/findings')).findings || [],
  loadRun: async (runIdOrObj, jobIdFallback) => {
    const runId = typeof runIdOrObj === 'string' ? runIdOrObj : runIdOrObj?.run_id;
    const jobId = jobIdFallback || jobForRun(runId);
    if (!runId && !jobId) throw new Error('run_id is required');

    if (runId && SIDE_WEAPON_RE.test(runId)) {
      const reportJson = await get('/api/ui-report/' + encodeURIComponent(runId) + '?format=json');
      RUN.isSideWeapon = true;
      applySideWeaponReport(reportJson, runId);
      return { run: reportJson, findings: FINDINGS };
    }

    try {
      if (!runId) throw new Error('no run_id');
      const [meta, findings] = await Promise.all([
        get('/api/run/' + encodeURIComponent(runId)),
        get('/api/run/' + encodeURIComponent(runId) + '/findings').then((d) => d.findings || []),
      ]);
      const merged = typeof runIdOrObj === 'object' ? { ...runIdOrObj, ...meta } : meta;
      applyRunData(merged, findings);
      return { run: merged, findings };
    } catch (primaryErr) {
      if (jobId) {
        try {
          const reportJson = await get('/api/scan/' + encodeURIComponent(jobId) + '/report?format=json');
          applyRunData(reportJson, reportJson.findings || [], reportJson.observations || []);
          return { run: reportJson, findings: reportJson.findings || [] };
        } catch {
          const uiJson = await get('/api/ui-job/' + encodeURIComponent(jobId) + '/report?format=json');
          RUN.isSideWeapon = true;
          applySideWeaponReport(uiJson, runId);
          return { run: uiJson, findings: FINDINGS };
        }
      }
      if (runId) {
        try {
          const uiJson = await get('/api/ui-report/' + encodeURIComponent(runId) + '?format=json');
          RUN.isSideWeapon = true;
          applySideWeaponReport(uiJson, runId);
          return { run: uiJson, findings: FINDINGS };
        } catch {
          throw primaryErr;
        }
      }
      throw primaryErr;
    }
  },
  ready: null,
};
window.ItadoriAPI = API;

async function bootstrap() {
  try {
    const me = await get('/api/me').catch((e) => {
      if (e && e.status === 404) return null;
      throw e;
    });
    if (me) {
      API.connected = true;
      API.capabilities.hosted = !!me.hosted;
      API.capabilities.auth_required = !!me.auth_required;
      if (me.auth_required && !me.authenticated) {
        API.user = null;
        API.authRequired = true;
        API.live = false;
        API.error = 'login required';
        document.dispatchEvent(new CustomEvent('itadori:data'));
        if (window.ItadoriRerender) window.ItadoriRerender();
        return;
      }
      API.user = me.user || null;
      API.authRequired = false;
    }

    const [caps, runsRes] = await Promise.all([
      get('/api/capabilities').catch(() => null),
      get('/api/runs'),
    ]);
    if (caps) {
      API.capabilities = caps;
      if (caps.user) API.user = caps.user;
    }
    const runs = runsRes.runs || [];
    API.connected = true;
    API.authRequired = false;

    const params = new URLSearchParams(location.search);
    const requestedRunId = params.get('run');
    const requestedJobId = params.get('job');
    const targetRun = requestedRunId
      ? (runs.find((r) => r.run_id === requestedRunId) || requestedRunId)
      : (requestedJobId || runs[0]);

    if (!targetRun) {
      API.live = false;
      API.error = 'dashboard reachable — no runs stored yet';
      document.dispatchEvent(new CustomEvent('itadori:data'));
      if (window.ItadoriRerender) window.ItadoriRerender();
      return;
    }

    await API.loadRun(targetRun, requestedJobId);
  } catch (e) {
    if (e.status === 401) {
      API.connected = true;
      API.authRequired = true;
      API.live = false;
      API.error = 'access token required';
      document.dispatchEvent(new CustomEvent('itadori:data'));
      if (window.ItadoriRerender) window.ItadoriRerender();
      return;
    }
    API.connected = false;
    API.authRequired = false;
    const params = new URLSearchParams(location.search);
    const requestedRunId = params.get('run');
    const requestedJobId = params.get('job');
    if (requestedRunId && SIDE_WEAPON_RE.test(requestedRunId)) {
      try {
        await API.loadRun(requestedRunId, requestedJobId);
        return;
      } catch { /* fall through to demo mode */ }
    }
    API.live = false;
    API.error = e.message;
    document.dispatchEvent(new CustomEvent('itadori:data'));
    if (window.ItadoriRerender) window.ItadoriRerender();
  }
}

API.refresh = bootstrap;
API.ready = bootstrap();

export default API;
