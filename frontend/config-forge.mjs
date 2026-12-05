/* ITADORI scan-forge — Vite dev-server middleware.
 *
 * Node twin of itadori-ui/serve.py's /api/scan-custom: builds a
 * config.ui.<host>.yaml from the entered target + armed technique chips,
 * writes it into the challenger repo (the dashboard's config dir), then
 * asks the dashboard to launch it. Backend untouched — this lives in the
 * frontend dev server only.
 *
 * POST /api/scan-custom  {target: "host[:port][/path]", checks: ["xss", ...]}
 *   -> 201 {job_id, config} | 400 {error} | 502 {error, config}
 *
 * Overrides: CHALLENGER_CONFIG_DIR, CHALLENGER_BACKEND env vars.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const DEFAULT_CONFIG_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)), '..', 'security_challenger_mvp');

// UI chip name -> config schema key (the two that differ).
const UI_TO_CONFIG_CHECK = {
  secrets_scan: 'secrets',
  prober_enrichment: 'prober',
};

// All 46 techniques with their full46 default options, in config order.
// Mirrors config.dicompute.full46.yaml — the validator proves parity.
const CHECK_BLOCKS = [
  // ---- Reconnaissance (14) ----
  ['fingerprint_tech', ['use_builtin_dataset: true']],
  ['waf_fingerprint', []],
  ['js_dependency_scan', []],
  ['dns_email_security', []],
  ['subdomain_takeover', ['enumerate_subdomains: true']],
  ['tls_certificate', []],
  ['sensitive_paths', []],
  ['http_methods', []],
  ['jwt_analysis', []],
  ['secrets', ['use_builtin: true', 'strict: true']],
  ['prober', ['favicon: true', 'redirect_chain: true', 'timing: true',
              'cdn: true', 'tls_probe: true', 'timing_samples: 2']],
  ['dependency_audit', ['probe_remote: true', 'max_dependencies: 200']],
  ['port_scan', ['ports: [443]', 'max_ports: 64', 'connect_timeout_seconds: 1.5']],
  ['cloud_config', ['enumerate_buckets: false', 'probe_metadata: false']],
  // ---- Delivery (10) ----
  ['headers', ['accepted_absent: []']],
  ['cookies', []],
  ['cors', []],
  ['open_redirect', ['parameters: [next, url, redirect, return, returnUrl]']],
  ['graphql_introspection', []],
  ['cache_poisoning_headers', []],
  ['rule_engine', ['use_builtin: true', 'strict: true', 'max_rule_requests: 10']],
  ['host_header_injection', ['parameters: []']],
  ['csrf', ['parameters: []']],
  ['session_security', ['sample_count: 2']],
  // ---- Exploitation confirmation (22) ----
  ['xss', ['parameters: [q, search, query]', 'stored_check_enabled: false']],
  ['sqli', ['parameters: [id, q, query]', 'boolean_pair_enabled: true',
            'timing_probe_enabled: true', 'timing_delay_seconds: 2.0']],
  ['ssrf', ['parameters: [webhook_url, image_url, callback, url]',
            'timeout_seconds: 2.0', 'callback_host: 127.0.0.1']],
  ['ssti', ['parameters: [q, search, query, name, template]']],
  ['lfi', ['parameters: [file, path, page, include, template]']],
  ['crlf_injection', ['parameters: [q, search, redirect, url, next]']],
  ['jwt_security', ['parameters: [token, jwt, access_token, id_token]']],
  ['nosqli', ['parameters: [q, search, query, id]']],
  ['xxe', ['parameters: []']],
  ['cmdi', ['parameters: [q, cmd, host, ip, ping]']],
  ['xpath_injection', ['parameters: [q, search, query, id]']],
  ['idor', ['parameters: [id, user, account, order]']],
  ['websocket_injection', ['endpoints: []']],
  ['grpc_security', []],
  ['iast_correlation', ['probe_paths: ["/"]']],
  ['request_smuggling', []],
  ['race_condition', ['path: null', 'method: POST', 'requests: 5',
                      'expect_single_success: false']],
  ['cache_deception', []],
  ['reset_poisoning', ['username_value: test@example.com']],
  ['dom_xss', ['parameters: [q, search, query, name, next, callback]', 'probe_hash: true']],
  ['multi_account_idor', ['path: null', 'account_a_headers: {}',
                          'account_b_headers: {}']],
  ['llm_security', ['endpoints: []', 'canary_probe: true', 'leakage_probe: true']],
];

const KNOWN_KEYS = new Set(CHECK_BLOCKS.map(([k]) => k));
const LOOPBACK_RE = /^(localhost|127\.\d+\.\d+\.\d+)$/i;

export class ForgeError extends Error {}

function normalizeLimits(limits = {}) {
  const concurrency = limits.concurrency == null ? 8 : Number(limits.concurrency);
  const rate = limits.rate == null ? 8 : Number(limits.rate);
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 64) {
    throw new ForgeError('concurrency must be an integer between 1 and 64');
  }
  if (!Number.isFinite(rate) || rate <= 0 || rate > 100) {
    throw new ForgeError('rate must be between 0.1 and 100 requests/second');
  }
  return { concurrency, rate, burst: Math.max(1, Math.min(100, Math.ceil(rate))) };
}

export function isPlaywrightChromiumAvailable(configDir = DEFAULT_CONFIG_DIR) {
  const winPkg = path.join(configDir, '.venv', 'Lib', 'site-packages', 'playwright');
  let hasPkg = fs.existsSync(winPkg);
  if (!hasPkg) {
    const libDir = path.join(configDir, '.venv', 'lib');
    try {
      for (const entry of fs.readdirSync(libDir)) {
        if (entry.startsWith('python') && fs.existsSync(path.join(libDir, entry, 'site-packages', 'playwright'))) {
          hasPkg = true;
          break;
        }
      }
    } catch { /* ignore */ }
  }
  if (!hasPkg) return false;

  const envRoot = process.env.PLAYWRIGHT_BROWSERS_PATH;
  const roots = envRoot
    ? [envRoot]
    : [
        'D:\\Apps\\ms-playwright',
        path.join(os.homedir(), 'AppData', 'Local', 'ms-playwright'),
        path.join(os.homedir(), '.cache', 'ms-playwright'),
      ];
  for (const root of roots) {
    try {
      const entries = fs.readdirSync(root);
      if (entries.some((e) => e.startsWith('chromium-') || e.startsWith('chromium_headless_shell-'))) {
        return true;
      }
    } catch { /* ignore */ }
  }
  return false;
}

export function buildConfig(target, checks, limits) {
  const lim = normalizeLimits(limits);
  target = (target || '').trim();
  if (!target) throw new ForgeError('target is required');
  if (!target.includes('://')) target = 'https://' + target;
  let parsed;
  try { parsed = new URL(target); } catch { throw new ForgeError('target is not a valid URL'); }
  if (parsed.username || parsed.password) throw new ForgeError('target URL must not contain userinfo');
  const host = (parsed.hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host) throw new ForgeError('target URL must contain a hostname');
  const port = parsed.port ? Number(parsed.port) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new ForgeError('invalid port in target URL');
  const pathPart = parsed.pathname || '/';

  if (!Array.isArray(checks) || !checks.length) throw new ForgeError('checks must be a non-empty list');
  const selected = new Set();
  const unknown = [];
  for (const c of checks) {
    const key = UI_TO_CONFIG_CHECK[c] || c;
    if (KNOWN_KEYS.has(key)) selected.add(key);
    else unknown.push(c);
  }
  if (unknown.length) throw new ForgeError('unknown techniques: ' + [...new Set(unknown)].sort().join(', '));

  const lab = LOOPBACK_RE.test(host);
  const fnameHost = host.replace(/[^A-Za-z0-9.-]/g, '-');
  const fname = 'config.ui.' + fnameHost + (port === 443 ? '' : `-${port}`) + '.yaml';
  const targetUrl = `https://${host}` + (port === 443 ? '' : `:${port}`) + pathPart;

  const lines = [
    '# Generated by itadori scan console — safe to edit or delete.',
    `# target ${targetUrl} · ${selected.size} of ${CHECK_BLOCKS.length} techniques armed · ${lim.concurrency}x concurrency · ${lim.rate} req/s`,
    'authorization:',
    '  acknowledged: true',
    '',
    'scope:',
    '  allowed_hosts:',
    `    - ${host}`,
    '  allowed_schemes:',
    '    - https',
    '  allowed_ports_by_scheme:',
    '    https:',
    `      - ${port}`,
    '',
    'lab:',
    `  enabled: ${lab}`,
    `  allow_loopback: ${lab}`,
  ];
  if (lab) lines.push('  allowed_hosts:', `    - ${host}`,
                      '  allowed_ports_by_scheme:', '    https:', `      - ${port}`);
  lines.push(
    '',
    'limits:',
    '  timeout_seconds: 15.0',
    '  connect_timeout_seconds: 5.0',
    '  max_response_bytes: 2097152',
    '  max_header_bytes: 65536',
    '  max_redirects: 5',
    `  requests_per_second: ${lim.rate}`,
    `  burst: ${lim.burst}`,
    `  max_concurrent_targets: ${lim.concurrency}`,
    '',
    'kill_chain:',
    '  max_phase: exploitation_confirmation',
    '',
    'checks:',
  );
  const warnings = [];
  if (selected.has('cloud_config')) {
    const w = 'cloud_config defaults keep enumerate_buckets=false and probe_metadata=false — the check will be a no-op until you enable one of those flags in the generated YAML.';
    warnings.push(w);
    console.warn(`[config-forge] WARNING: ${w}`);
  }
  if (selected.has('port_scan') && port === 443) {
    const w = 'port_scan defaults to ports=[443], which matches the target web port only — the check will be a no-op until you clear ports: [] or add non-web ports.';
    warnings.push(w);
    console.warn(`[config-forge] WARNING: ${w}`);
  }
  for (const [key, extra] of CHECK_BLOCKS) {
    lines.push(`  ${key}:`, `    enabled: ${selected.has(key)}`);
    if (key === 'cloud_config' && selected.has('cloud_config')) {
      lines.push(`    # WARNING: ${warnings[0]}`);
    }
    if (key === 'port_scan' && selected.has('port_scan') && port === 443) {
      const pw = warnings.find((x) => x.startsWith('port_scan'));
      if (pw) lines.push(`    # WARNING: ${pw}`);
    }
    for (const opt of extra) lines.push(`    ${opt}`);
  }
  const headless = isPlaywrightChromiumAvailable();
  const crawlerWarn = headless
    ? []
    : (() => {
        console.warn('[config-forge] Playwright/Chromium not available; falling back to headless: false — SPA coverage is reduced.');
        return ['  # WARNING: Playwright/Chromium unavailable; falling back to static crawl — SPA coverage is reduced.'];
      })();
  lines.push(
    '',
    'crawler:',
    '  enabled: true',
    ...crawlerWarn,
    `  headless: ${headless}`,
    '  max_pages: 30',
    '  max_depth: 2',
    '  same_host_only: true',
    '  strategy: breadth-first',
    '  filter_similar: true',
    '  promotion_threshold: 5',
    '  content_similarity: true',
    '  known_files: true',
    '  js_mining: true',
    '  collect_forms: true',
    '  extension_filter: [css, png, jpg, jpeg, gif, svg, ico, woff, woff2, ttf]',
    '',
    'storage:',
    '  directory: ./data',
    '  database: ./data/scans.sqlite3',
    '',
    'reporting:',
    '  severity_threshold: informational',
    '  formats:',
    '    - json',
    '    - html',
    '    - sarif',
    '    - markdown',
    '    - txt',
    '    - pdf',
    '',
    'verification:',
    '  refute_votes_enabled: true',
    '  timing_reverify_enabled: true',
    '  retries: 1',
    '  backoff_seconds: 0.5',
    '',
    'ai:',
    '  enabled: false',
    '',
    'intel:',
    '  enabled: false',
    '',
    'targets:',
    `  - ${targetUrl}`,
    '',
  );
  return { fname, yaml: lines.join('\n'), warnings };
}

function sendJson(res, status, obj) {
  const data = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}

function forwardLaunch(backend, fname) {
  return new Promise((resolve, reject) => {
    const u = new URL(backend);
    const req = http.request({
      hostname: u.hostname,
      port: u.port || 8000,
      path: '/api/scan',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Challenger-Client': 'challenger-dashboard' },
      timeout: 15000,
    }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => resolve({ status: resp.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('dashboard timed out')));
    req.on('error', reject);
    req.end(JSON.stringify({ config: fname }));
  });
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new ForgeError('body must be JSON')); }
    });
    req.on('error', reject);
  });
}

function pythonBin(configDir) {
  const candidates = [
    process.env.CHALLENGER_PYTHON,
    path.join(configDir, '.venv', 'Scripts', 'python.exe'),
    path.join(configDir, '.venv', 'bin', 'python'),
  ].filter(Boolean);
  for (const c of candidates) { try { if (fs.existsSync(c)) return c; } catch { /* next */ } }
  return 'python';
}

function startUiJob(configDir, weapon, args) {
  const jobId = randomUUID().replace(/-/g, '').slice(0, 12);
  const logDir = path.join(configDir, 'data', 'jobs');
  fs.mkdirSync(logDir, { recursive: true });
  const logPath = path.join(logDir, `ui-${weapon}-${jobId}.log`);
  const py = pythonBin(configDir);
  const argv = ['-u', '-m', 'challenger', ...args];
  const fd = fs.openSync(logPath, 'a');
  const job = {
    job_id: jobId, weapon, status: 'running', exit_code: null, killed: false,
    started_epoch: Date.now() / 1000, log_file: logPath, log: '',
    command: [py, ...argv].join(' '), proc: null, _fd: fd,
  };
  const append = (chunk) => {
    const s = chunk.toString('utf8');
    job.log = (job.log + s).slice(-65536);
    try { fs.writeSync(fd, s); } catch { /* closed */ }
  };
  append(`$ ${job.command}\n[ui-job ${jobId}] started ${new Date().toISOString()}\n`);
  const proc = spawn(py, argv, { cwd: configDir, windowsHide: true });
  job.proc = proc;
  proc.stdout.on('data', append);
  proc.stderr.on('data', append);
  proc.on('error', (e) => append(`\n[ui-job ${jobId}] spawn error: ${e.message}\n`));
  proc.on('close', (code) => {
    job.exit_code = code == null ? -1 : code;
    job.status = job.killed ? 'aborted' : (job.exit_code === 0 ? 'finished' : `exit_${job.exit_code}`);
    append(`\n[ui-job ${jobId}] ${job.status} (exit ${job.exit_code})\n`);
    try { fs.closeSync(fd); } catch { /* already closed */ }
  });
  return job;
}

const UI_REPORT_ID_RE = /^[A-Za-z0-9._-]+$/;
const UI_REPORT_FORMATS = {
  json: ['.json', 'application/json; charset=utf-8'],
  md: ['.md', 'text/markdown; charset=utf-8'],
  markdown: ['.md', 'text/markdown; charset=utf-8'],
  txt: ['.txt', 'text/plain; charset=utf-8'],
};

function extractRunId(logText) {
  const m = String(logText || '').match(/Run ID:\s*(\S+)/);
  return m ? m[1].trim() : null;
}

function uiReportFiles(configDir, runId) {
  if (!runId || !UI_REPORT_ID_RE.test(runId)) return null;
  const dataDir = path.join(configDir, 'data');
  const out = {};
  for (const [fmt, [ext]] of [['json', ['.json']], ['md', ['.md']], ['txt', ['.txt']]]) {
    try { out[fmt] = fs.existsSync(path.join(dataDir, runId + ext)); }
    catch { out[fmt] = false; }
  }
  return out;
}

function serveUiReport(res, configDir, reportId, fmt) {
  if (!reportId || !UI_REPORT_ID_RE.test(reportId)) {
    return sendJson(res, 400, { error: 'invalid report id' });
  }
  const spec = UI_REPORT_FORMATS[(fmt || 'json').toLowerCase()];
  if (!spec) {
    return sendJson(res, 400, { error: `unsupported format '${fmt}'` });
  }
  const [ext, ctype] = spec;
  const dataDir = path.resolve(configDir, 'data');
  const filePath = path.resolve(dataDir, reportId + ext);
  if (!filePath.startsWith(dataDir + path.sep)) {
    return sendJson(res, 403, { error: 'forbidden' });
  }
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { error: `report ${reportId}${ext} not found` });
  }
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, { 'Content-Type': ctype, 'Content-Length': buf.length });
  res.end(buf);
}

function describeUiJob(job, configDir) {
  const runId = extractRunId(job.log);
  const finished = job.status !== 'running';
  return {
    job_id: job.job_id,
    weapon: job.weapon,
    status: job.status,
    exit_code: job.exit_code,
    started_epoch: job.started_epoch,
    elapsed_seconds: Math.round((Date.now() / 1000 - job.started_epoch) * 10) / 10,
    command: job.command,
    log_tail: job.log.slice(-4000),
    log_file: job.log_file,
    run_id: runId,
    reports: finished && runId && configDir ? uiReportFiles(configDir, runId) : null,
  };
}

export function scanCustomMiddleware(configDir = DEFAULT_CONFIG_DIR, backend = 'http://127.0.0.1:8000') {
  const uiJobs = new Map();
  return async (req, res, next) => {
    const u = new URL(req.url || '/', 'http://localhost');
    const reqPath = u.pathname;

    if (req.method === 'GET' && reqPath.startsWith('/api/ui-report/')) {
      const reportId = decodeURIComponent(reqPath.slice('/api/ui-report/'.length));
      return serveUiReport(res, configDir, reportId, u.searchParams.get('format') || 'json');
    }

    if (req.method === 'GET' && reqPath.startsWith('/api/ui-job/')) {
      if (reqPath.endsWith('/report')) {
        const jobId = reqPath.slice('/api/ui-job/'.length, -'/report'.length);
        const job = uiJobs.get(jobId);
        if (!job) return sendJson(res, 404, { error: 'job not found' });
        const runId = extractRunId(job.log);
        if (!runId) return sendJson(res, 404, { error: 'report id not available yet' });
        return serveUiReport(res, configDir, runId, u.searchParams.get('format') || 'json');
      }
      const job = uiJobs.get(reqPath.slice('/api/ui-job/'.length));
      return job ? sendJson(res, 200, describeUiJob(job, configDir))
                 : sendJson(res, 404, { error: 'job not found' });
    }

    if (req.method !== 'POST') return next();

    if (reqPath.startsWith('/api/ui-job/') && reqPath.endsWith('/abort')) {
      const job = uiJobs.get(reqPath.slice('/api/ui-job/'.length, -'/abort'.length));
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      if (job.status === 'running') {
        job.killed = true;
        try { job.proc.kill(); } catch { /* already dead */ }
      }
      return sendJson(res, 200, describeUiJob(job, configDir));
    }

    if (reqPath === '/api/source-scan' || reqPath === '/api/mobile-scan' || reqPath === '/api/binary-scan' || reqPath === '/api/repo-scan' || reqPath === '/api/git-scan' || reqPath === '/api/apk-scan' || reqPath === '/api/desktop-scan' || reqPath === '/api/deep-scan' || reqPath === '/api/runtime-scan' || reqPath === '/api/ipa-scan' || reqPath === '/api/emu-scan' || reqPath === '/api/rev-scan' || reqPath === '/api/mission') {
      let payload;
      try { payload = await readJson(req); }
      catch (e) { return sendJson(res, 400, { error: e.message }); }
      if (!fs.existsSync(configDir) || !fs.statSync(configDir).isDirectory()) {
        return sendJson(res, 500, { error: `config dir not found: ${configDir} (set CHALLENGER_CONFIG_DIR to the challenger repo)` });
      }
      try {
        let args, weapon;
        if (reqPath === '/api/source-scan') {
          const history = payload.history === true;
          const target = String(payload.target || payload.repo_path || '').trim();
          if (!target) throw new ForgeError('target is required (GitHub URL, git URL, or local directory path)');
          if (history) {
            if (!target.includes('://')) {
              if (!fs.existsSync(target)) throw new ForgeError(`path not found: ${target}`);
              if (!fs.existsSync(path.join(target, '.git'))) throw new ForgeError(`not a git repository (no .git): ${target}`);
            } else if (!/^https?:\/\//i.test(target)) {
              throw new ForgeError('source-scan --history URLs must start with http:// or https://');
            }
            const maxCommits = payload.max_commits == null ? 200 : Number(payload.max_commits);
            if (!Number.isInteger(maxCommits) || maxCommits < 1 || maxCommits > 10000) {
              throw new ForgeError('max_commits must be an integer between 1 and 10000');
            }
            args = ['source-scan', target, '--history', '--max-commits', String(maxCommits)];
          } else {
            if (target.includes('://') && !/github\.com/i.test(target)) {
              throw new ForgeError('source-scan tree URLs must be GitHub repository URLs (https://github.com/<owner>/<repo>)');
            }
            if (!target.includes('://') && !fs.existsSync(target)) {
              throw new ForgeError(`local path not found: ${target}`);
            }
            args = ['source-scan', target];
            if (payload.ref) args.push('--ref', String(payload.ref));
            if (payload.intel === false) args.push('--no-intel');
          }
          weapon = 'source-scan';
        } else if (reqPath === '/api/mobile-scan') {
          const mPath = String(payload.target || payload.apk_path || payload.ipa_path || '').trim();
          if (!mPath) throw new ForgeError('target is required (local .apk/.ipa path or http(s) URL to an .apk)');
          if (mPath.includes('://')) {
            if (!/^https?:\/\//i.test(mPath)) throw new ForgeError('mobile-scan URLs must be http(s):// URLs to an .apk file');
          } else if (!fs.existsSync(mPath)) {
            throw new ForgeError(`path not found: ${mPath}`);
          }
          args = ['mobile-scan', mPath];
          if (payload.recover === true) args.push('--recover');
          weapon = 'mobile-scan';
        } else if (reqPath === '/api/binary-scan') {
          const bPath = String(payload.path || payload.target || '').trim();
          if (!bPath) throw new ForgeError('path is required (.exe/.dll/.asar, ELF/Mach-O binary, or directory)');
          if (!fs.existsSync(bPath)) throw new ForgeError(`path not found: ${bPath}`);
          args = ['binary-scan', bPath];
          if (payload.stage) args.push('--stage', String(payload.stage));
          if (payload.recover === true) args.push('--recover');
          if (payload.nofloss === true) args.push('--no-floss');
          if (payload.nodecompile === true) args.push('--no-decompile');
          weapon = 'binary-scan';
        } else if (reqPath === '/api/repo-scan') {
          const target = String(payload.target || '').trim();
          if (!target) throw new ForgeError('target is required (GitHub URL or local directory path)');
          if (target.includes('://') && !/github\.com/i.test(target)) {
            throw new ForgeError('repo-scan URLs must be GitHub repository URLs (https://github.com/<owner>/<repo>)');
          }
          if (!target.includes('://') && !fs.existsSync(target)) {
            throw new ForgeError(`local path not found: ${target}`);
          }
          args = ['repo-scan', target];
          weapon = 'repo-scan';
          if (payload.ref) args.push('--ref', String(payload.ref));
          if (payload.intel === false) args.push('--no-intel');
          if (payload.max_file_bytes != null) {
            const mfb = Number(payload.max_file_bytes);
            if (!Number.isInteger(mfb) || mfb < 1024) throw new ForgeError('max_file_bytes must be an integer >= 1024');
            args.push('--max-file-bytes', String(mfb));
          }
        } else if (reqPath === '/api/git-scan') {
          const repoPath = String(payload.repo_path || '').trim();
          if (!repoPath) throw new ForgeError('repo_path is required (path to a git repository)');
          if (!fs.existsSync(repoPath)) throw new ForgeError(`path not found: ${repoPath}`);
          if (!fs.existsSync(path.join(repoPath, '.git'))) throw new ForgeError(`not a git repository (no .git): ${repoPath}`);
          const maxCommits = payload.max_commits == null ? 200 : Number(payload.max_commits);
          if (!Number.isInteger(maxCommits) || maxCommits < 1 || maxCommits > 10000) {
            throw new ForgeError('max_commits must be an integer between 1 and 10000');
          }
          args = ['git-scan', repoPath, '--max-commits', String(maxCommits)];
          weapon = 'git-scan';
        } else if (reqPath === '/api/apk-scan') {
          const apkPath = String(payload.apk_path || '').trim();
          if (!apkPath) throw new ForgeError('apk_path is required (local .apk path or http(s) URL to one)');
          if (apkPath.includes('://')) {
            if (!/^https?:\/\//i.test(apkPath)) throw new ForgeError('apk-scan URLs must be http(s):// URLs to an .apk file');
          } else {
            if (!fs.existsSync(apkPath)) throw new ForgeError(`path not found: ${apkPath}`);
            if (!/\.apk$/i.test(apkPath)) throw new ForgeError(`not an .apk file: ${apkPath}`);
          }
          args = ['apk-scan', apkPath];
          weapon = 'apk-scan';
        } else if (reqPath === '/api/desktop-scan') {
          const deskPath = String(payload.path || '').trim();
          if (!deskPath) throw new ForgeError('path is required (.exe/.dll file, .asar archive, or Electron app directory)');
          if (!fs.existsSync(deskPath)) throw new ForgeError(`path not found: ${deskPath}`);
          args = ['desktop-scan', deskPath];
          weapon = 'desktop-scan';
        } else if (reqPath === '/api/deep-scan') {
          const deepPath = String(payload.path || '').trim();
          if (!deepPath) throw new ForgeError('path is required (local PE/ELF/Mach-O binary)');
          if (!fs.existsSync(deepPath)) throw new ForgeError(`path not found: ${deepPath}`);
          if (!fs.statSync(deepPath).isFile()) throw new ForgeError(`not a file: ${deepPath}`);
          args = ['deep-scan', deepPath];
          weapon = 'deep-scan';
        } else if (reqPath === '/api/runtime-scan') {
          const spawn = String(payload.spawn || '').trim();
          if (!spawn) throw new ForgeError('spawn is required (command line to run under instrumentation)');
          if (payload.pid != null) throw new ForgeError('runtime-scan via the UI supports spawn only');
          const duration = payload.duration == null ? 20 : Number(payload.duration);
          if (!Number.isFinite(duration) || duration < 2 || duration > 300) {
            throw new ForgeError('duration must be between 2 and 300 seconds');
          }
          args = ['runtime-scan', '--spawn', spawn, '--duration', String(duration)];
          weapon = 'runtime-scan';
        } else if (reqPath === '/api/emu-scan') {
          const emuPath = String(payload.path || '').trim();
          if (!emuPath) throw new ForgeError('path is required (local PE .exe/.dll or Linux ELF binary)');
          if (!fs.existsSync(emuPath)) throw new ForgeError(`path not found: ${emuPath}`);
          if (!fs.statSync(emuPath).isFile()) throw new ForgeError(`not a file: ${emuPath}`);
          const timeout = payload.timeout == null ? 30 : Number(payload.timeout);
          if (!Number.isFinite(timeout) || timeout < 2 || timeout > 600) {
            throw new ForgeError('timeout must be between 2 and 600 seconds');
          }
          args = ['emu-scan', emuPath, '--timeout', String(timeout)];
          weapon = 'emu-scan';
        } else if (reqPath === '/api/rev-scan') {
          const revPath = String(payload.path || '').trim();
          if (!revPath) throw new ForgeError('path is required (local PE .exe/.dll, Linux ELF, or Mach-O binary)');
          if (!fs.existsSync(revPath)) throw new ForgeError(`path not found: ${revPath}`);
          if (!fs.statSync(revPath).isFile()) throw new ForgeError(`not a file: ${revPath}`);
          const funcs = payload.functions == null ? 12 : Number(payload.functions);
          if (!Number.isInteger(funcs) || funcs < 1 || funcs > 24) {
            throw new ForgeError('functions must be an integer between 1 and 24');
          }
          args = ['rev-scan', revPath, '--functions', String(funcs)];
          if (payload.nofloss === true) args.push('--no-floss');
          weapon = 'rev-scan';
        } else if (reqPath === '/api/mission') {
          const mTarget = String(payload.target || '').trim();
          if (!mTarget) throw new ForgeError('target is required (http(s) URL, GitHub URL, local directory, .apk, .ipa, or binary)');
          if (mTarget.includes('://')) {
            if (!/^https?:\/\//i.test(mTarget)) throw new ForgeError('mission URLs must be http(s):// URLs');
          } else if (!fs.existsSync(mTarget)) {
            throw new ForgeError(`local path not found: ${mTarget}`);
          }
          args = ['mission', mTarget];
          weapon = 'mission';
          if (payload.web === true) args.push('--web');
          if (payload.emu === true) args.push('--emu');
          if (payload.probe === true) args.push('--probe');
          if (payload.probe_max != null) {
            const pm = Number(payload.probe_max);
            if (!Number.isInteger(pm) || pm < 1 || pm > 100) throw new ForgeError('probe_max must be an integer between 1 and 100');
            args.push('--probe-max', String(pm));
          }
          if (payload.max_commits != null) {
            const mc = Number(payload.max_commits);
            if (!Number.isInteger(mc) || mc < 1 || mc > 10000) throw new ForgeError('max_commits must be an integer between 1 and 10000');
            args.push('--max-commits', String(mc));
          }
          if (payload.intel === false) args.push('--no-intel');
        } else {
          const ipaPath = String(payload.ipa_path || '').trim();
          if (!ipaPath) throw new ForgeError('ipa_path is required (local .ipa path)');
          if (!fs.existsSync(ipaPath)) throw new ForgeError(`path not found: ${ipaPath}`);
          if (!/\.ipa$/i.test(ipaPath)) throw new ForgeError(`not an .ipa file: ${ipaPath}`);
          args = ['ipa-scan', ipaPath];
          weapon = 'ipa-scan';
        }
        const job = startUiJob(configDir, weapon, args);
        uiJobs.set(job.job_id, job);
        const out = describeUiJob(job, configDir);
        delete out.log_tail;
        return sendJson(res, 201, out);
      } catch (e) {
        return sendJson(res, 400, { error: e.message });
      }
    }

    if (reqPath !== '/api/scan-custom') return next();
    let payload;
    try { payload = await readJson(req); }
    catch { return sendJson(res, 400, { error: 'body must be JSON: {target, checks[]}' }); }
    let forged;
    try { forged = buildConfig(payload.target, payload.checks, payload.limits); }
    catch (e) { return sendJson(res, 400, { error: e.message }); }
    if (!fs.existsSync(configDir) || !fs.statSync(configDir).isDirectory()) {
      return sendJson(res, 500, { error: `config dir not found: ${configDir} (set CHALLENGER_CONFIG_DIR to the challenger repo)` });
    }
    fs.writeFileSync(path.join(configDir, forged.fname), forged.yaml, 'utf8');
    try {
      const up = await forwardLaunch(backend, forged.fname);
      let out;
      try { out = JSON.parse(up.body); } catch { out = { raw: up.body.slice(0, 500) }; }
      out.config = forged.fname;
      if (Array.isArray(forged.warnings) && forged.warnings.length && !Array.isArray(out.warnings)) {
        out.warnings = forged.warnings;
      }
      sendJson(res, up.status, out);
    } catch (e) {
      sendJson(res, 502, {
        error: `config written as ${forged.fname} but the dashboard is unreachable (${e.message}) — start it with: python -m challenger dashboard --port 8000`,
        config: forged.fname,
      });
    }
  };
}
