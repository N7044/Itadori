"""Interactive local dashboard for scan runs (read + operate).

Capabilities:
- JSON API + single-page UI: runs, findings, evidence, status donut,
  filtering/sorting/pagination, auto-refresh.
- MUTATIONS (POST): baseline accept/remove (run-level and finding-level),
  and scan launch (runs `challenger scan <config>` as a tracked background
  job with a capturable log).

Security model:
- Loopback-only by default. Non-loopback bind requires allow_remote=True AND
  an auth token; every request must then present it via the X-Challenger-Token
  header or ?token= query parameter (constant-time comparison).
- Mutations additionally require the custom header X-Challenger-Client:
  challenger-dashboard. Being a custom header, cross-origin browser forms
  cannot forge it without a CORS preflight, which this server never answers.
- Scan launch only accepts config filenames matching ^[A-Za-z0-9._-]+\\.ya?ml$
  that exist in the dashboard working directory — no paths, no arguments.
- Strict CSP (script/style from 'self' only), nosniff, no-store, frame DENY.
- The dashboard never renders response bodies or secrets: storage does not
  persist them and this module never re-fetches targets.
"""

from __future__ import annotations

import hmac
import json
import re
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from challenger.storage import Storage

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
_MUTATION_CLIENT_HEADER = "challenger-dashboard"
_CONFIG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.ya?ml$")

_PROGRESS_PREFIX = "[PROGRESS] "
_RUN_ID_RE = re.compile(r"Run ID:\s*(run-[0-9a-f]+)")
_REPORT_FORMATS = {
    "json": (".json", "application/json"),
    "html": (".html", "text/html; charset=utf-8"),
    "md": (".md", "text/markdown; charset=utf-8"),
    "txt": (".txt", "text/plain; charset=utf-8"),
    "pdf": (".pdf", "application/pdf"),
    "sarif": (".sarif", "application/sarif+json"),
}


def _parse_progress(text: str) -> dict | None:
    """Fold [PROGRESS] event lines from a scan log into a live status summary.

    Pure function of the log text: start/target_start/check/target_done/
    finished events become per-target counters, per-phase tallies, a global
    percent, and the last ~60 check events (each tagged with a sequence
    number 'n' so pollers can render only new ones).
    """
    run_id: str | None = None
    targets_total: int | None = None
    targets_done = 0
    live: dict[str, tuple[int, int]] = {}
    current_target: str | None = None
    phases: dict[str, dict] = {}
    recent: list[dict] = []
    finished: dict | None = None
    n = 0
    for line in text.splitlines():
        if not line.startswith(_PROGRESS_PREFIX):
            continue
        try:
            ev = json.loads(line[len(_PROGRESS_PREFIX):])
        except (json.JSONDecodeError, ValueError):
            continue
        kind = ev.get("event")
        n += 1
        if kind == "start":
            run_id = ev.get("run_id")
            targets_total = ev.get("targets")
            continue
        ev["n"] = n
        if kind == "target_start":
            current_target = ev.get("target")
            recent.append(ev)
        elif kind == "check":
            if ev.get("target"):
                live[ev["target"]] = (ev.get("seq", 0), ev.get("planned", 0))
            ph = ev.get("phase") or "unknown"
            d = phases.setdefault(ph, {"done": 0, "errors": 0})
            d["done"] += 1
            if ev.get("status") == "error":
                d["errors"] += 1
            recent.append(ev)
        elif kind == "target_done":
            targets_done = ev.get("done", targets_done)
            live.pop(ev.get("target"), None)
            recent.append(ev)
        elif kind == "finished":
            finished = ev
    if run_id is None and not recent:
        return None
    pct: float | None = None
    if targets_total:
        frac = sum(min(s, p) / p for s, p in live.values() if p)
        pct = round(min((targets_done + frac) / targets_total, 1.0) * 100, 1)
    live_seq, live_planned = (0, 0)
    if current_target and current_target in live:
        live_seq, live_planned = live[current_target]
    return {
        "run_id": run_id,
        "targets_total": targets_total,
        "targets_done": targets_done,
        "current_target": current_target,
        "seq": live_seq,
        "planned": live_planned,
        "pct": pct,
        "phases": phases,
        "recent_events": recent[-60:],
        "finished": finished,
    }


def _report_files(report_dir: Path, run_id: str) -> dict[str, bool]:
    """Which report formats exist on disk for a run."""
    return {
        fmt: (report_dir / f"scan-{run_id}{ext}").is_file()
        for fmt, (ext, _ct) in _REPORT_FORMATS.items()
    }


class ScanJobManager:
    """Tracks background scan subprocesses launched from the dashboard."""

    def __init__(self, cwd: Path, log_dir: Path):
        self.cwd = cwd
        self.log_dir = log_dir
        self.jobs: dict[str, dict] = {}
        self._lock = threading.Lock()

    def available_configs(self) -> list[str]:
        return sorted(
            p.name
            for p in self.cwd.glob("config*.yaml")
            if _CONFIG_NAME_RE.match(p.name)
        ) + sorted(
            p.name
            for p in self.cwd.glob("config*.yml")
            if _CONFIG_NAME_RE.match(p.name)
        )

    def start(self, config_name: str) -> dict:
        if not _CONFIG_NAME_RE.match(config_name):
            raise ValueError("invalid config name")
        if not (self.cwd / config_name).is_file():
            raise FileNotFoundError(f"config '{config_name}' not found in {self.cwd}")

        job_id = uuid.uuid4().hex[:12]
        self.log_dir.mkdir(parents=True, exist_ok=True)
        log_path = self.log_dir / f"scan-job-{job_id}.log"
        log_fh = open(log_path, "ab")

        proc = subprocess.Popen(
            [sys.executable, "-m", "challenger", "scan", config_name, "--progress"],
            cwd=str(self.cwd),
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        job = {
            "job_id": job_id,
            "config": config_name,
            "pid": proc.pid,
            "started_epoch": time.time(),
            "log_file": str(log_path),
            "proc": proc,
            "log_fh": log_fh,
        }
        with self._lock:
            self.jobs[job_id] = job
        return self.describe(job_id)

    def describe(self, job_id: str) -> dict | None:
        with self._lock:
            job = self.jobs.get(job_id)
        if job is None:
            return None
        return self._describe_job(job)

    def list(self) -> list[dict]:
        with self._lock:
            jobs = list(self.jobs.values())
        return [self._describe_job(j) for j in jobs]

    def _describe_job(self, job: dict) -> dict:
        proc: subprocess.Popen = job["proc"]
        rc = proc.poll()
        status = "running" if rc is None else ("finished" if rc == 0 else f"exit_{rc}")
        log_tail = ""
        log_text = ""
        try:
            raw = Path(job["log_file"]).read_bytes()
            # Progress events are single-line JSON; parsing the whole log
            # (they are the only lines a silent CLI emits) is cheap.
            log_text = raw[-4 * 1024 * 1024:].decode("utf-8", errors="replace")
            log_tail = raw[-4000:].decode("utf-8", errors="replace")
        except OSError:
            pass
        # Structured events carry the live view; keep them out of the raw tail.
        log_tail = "\n".join(
            l for l in log_tail.splitlines() if not l.startswith(_PROGRESS_PREFIX)
        )
        progress = _parse_progress(log_text) if log_text else None
        run_id = (progress or {}).get("run_id")
        if run_id is None:
            m = _RUN_ID_RE.search(log_text)
            run_id = m.group(1) if m else None
        reports = (
            _report_files(self.log_dir.parent, run_id)
            if run_id and rc is not None else None
        )
        return {
            "job_id": job["job_id"],
            "config": job["config"],
            "status": status,
            "exit_code": rc,
            "started_epoch": job["started_epoch"],
            "elapsed_seconds": round(time.time() - job["started_epoch"], 1),
            "log_tail": log_tail,
            "progress": progress,
            "run_id": run_id,
            "reports": reports,
        }

    def job_log_text(self, job_id: str) -> str | None:
        """Full log text for a job (used by the report endpoint to resolve run ids)."""
        with self._lock:
            job = self.jobs.get(job_id)
        if job is None:
            return None
        try:
            return Path(job["log_file"]).read_bytes()[-4 * 1024 * 1024:].decode(
                "utf-8", errors="replace")
        except OSError:
            return ""

    def report_dir(self) -> Path:
        return self.log_dir.parent


_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Itadori — Security Operations</title>
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="bg-grid" aria-hidden="true"></div>

<header class="topbar">
  <div class="brand">
    <span class="brand-glyph" aria-hidden="true"></span>
    <span class="brand-name">ITADORI</span>
    <span class="brand-sub">security operations</span>
  </div>
  <nav class="tabs" id="tabs">
    <button class="tab" data-view="overview"><span class="kbd">1</span>Overview</button>
    <button class="tab" data-view="runs"><span class="kbd">2</span>Runs</button>
    <button class="tab" data-view="jobs"><span class="kbd">3</span>Scan jobs<span class="tab-badge" id="jobs-badge" hidden></span></button>
    <button class="tab" data-view="baseline"><span class="kbd">4</span>Baseline</button>
  </nav>
  <div class="top-right">
    <span class="live-dot" id="live-dot" title="live updates"></span>
    <span class="clock" id="clock"></span>
  </div>
</header>

<main>
  <!-- ======================= OVERVIEW ======================= -->
  <section class="view" id="view-overview">
    <div class="stat-row" id="stat-row">
      <div class="stat-card" style="--i:0">
        <div class="stat-label">Total scans</div>
        <div class="stat-value" id="stat-runs">0</div>
        <div class="stat-foot" id="stat-runs-foot">—</div>
      </div>
      <div class="stat-card danger" style="--i:1">
        <div class="stat-label">Confirmed findings</div>
        <div class="stat-value" id="stat-confirmed">0</div>
        <div class="stat-foot">across all runs</div>
      </div>
      <div class="stat-card ok" style="--i:2">
        <div class="stat-label">Rejected (clean)</div>
        <div class="stat-value" id="stat-rejected">0</div>
        <div class="stat-foot">probes proven safe</div>
      </div>
      <div class="stat-card warn" style="--i:3">
        <div class="stat-label">Needs review</div>
        <div class="stat-value" id="stat-inconclusive">0</div>
        <div class="stat-foot">inconclusive + errors</div>
      </div>
    </div>

    <div class="panel-grid">
      <div class="panel">
        <div class="panel-head"><h2>Severity distribution</h2><span class="panel-hint">confirmed findings, latest run per target</span></div>
        <div class="donut-wrap">
          <canvas id="donut" width="220" height="220"></canvas>
          <div class="donut-legend" id="donut-legend"></div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-head"><h2>Outcome distribution</h2><span class="panel-hint">findings by status, all runs</span></div>
        <div class="phases" id="phases"></div>
      </div>
      <div class="panel">
        <div class="panel-head"><h2>Recent activity</h2><span class="panel-hint">latest scans</span></div>
        <div class="activity" id="activity"></div>
      </div>
    </div>
  </section>

  <!-- ======================= RUNS ======================= -->
  <section class="view" id="view-runs">
    <div class="runs-layout">
      <aside class="runs-side">
        <div class="search-wrap">
          <svg viewBox="0 0 16 16" class="icon"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l4 4" stroke="currentColor" stroke-width="1.5"/></svg>
          <input id="run-search" type="search" placeholder="Filter runs…  ( / )" autocomplete="off">
        </div>
        <div id="runs-list" class="runs-list"></div>
      </aside>
      <div class="run-detail" id="run-detail">
        <div class="empty-state" id="run-empty">
          <div class="empty-glyph">◎</div>
          <p>Select a run to inspect its findings</p>
          <p class="dim">Every finding carries proof — confirmed, rejected, or honestly inconclusive.</p>
        </div>
        <div id="run-content" hidden>
          <div class="run-head">
            <div>
              <div class="run-id" id="run-id"></div>
              <div class="run-targets" id="run-targets"></div>
            </div>
            <div class="run-head-actions">
              <button class="btn ghost" id="accept-run">Accept run as baseline</button>
            </div>
          </div>
          <details class="targets-detail" id="run-targets-detail"><summary></summary><ul></ul></details>
          <div class="chip-row" id="run-chips"></div>
          <div class="findings-toolbar">
            <div class="search-wrap slim">
              <svg viewBox="0 0 16 16" class="icon"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l4 4" stroke="currentColor" stroke-width="1.5"/></svg>
              <input id="finding-search" type="search" placeholder="Filter findings…" autocomplete="off">
            </div>
            <select id="f-status"><option value="">all statuses</option></select>
            <select id="f-severity"><option value="">all severities</option></select>
          </div>
          <table class="findings-table">
            <thead><tr>
              <th data-sort="status">Status</th>
              <th data-sort="severity">Severity</th>
              <th data-sort="rule_id">Rule</th>
              <th data-sort="check">Check</th>
              <th>Rationale</th>
            </tr></thead>
            <tbody id="findings-body"></tbody>
          </table>
          <div class="table-foot" id="table-foot"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- ======================= JOBS ======================= -->
  <section class="view" id="view-jobs">
    <div class="panel launch-panel">
      <div class="panel-head"><h2>Launch a scan</h2><span class="panel-hint">runs as a background job</span></div>
      <div class="launch-row">
        <select id="config-select"></select>
        <button class="btn primary" id="launch-btn">Launch scan</button>
      </div>
    </div>
    <div id="jobs-list" class="jobs-list"></div>
  </section>

  <!-- ======================= BASELINE ======================= -->
  <section class="view" id="view-baseline">
    <div class="panel">
      <div class="panel-head"><h2>Accepted baseline</h2><span class="panel-hint">fingerprints treated as known/accepted in future runs</span></div>
      <div id="baseline-list"></div>
    </div>
  </section>
</main>

<!-- ======================= FINDING DRAWER ======================= -->
<div class="drawer-backdrop" id="drawer-backdrop" hidden></div>
<aside class="drawer" id="drawer" hidden>
  <div class="drawer-head">
    <div>
      <span class="pill" id="d-status"></span>
      <span class="sev-dot" id="d-sev"></span>
      <span class="drawer-title" id="d-rule"></span>
    </div>
    <button class="drawer-close" id="drawer-close" aria-label="Close">✕</button>
  </div>
  <div class="drawer-body">
    <p class="drawer-rationale" id="d-rationale"></p>
    <div class="drawer-meta" id="d-meta"></div>
    <div id="d-votes"></div>
    <h3>Evidence</h3>
    <div id="d-evidence"></div>
    <div class="drawer-actions">
      <button class="btn ghost" id="d-accept">Accept finding</button>
      <button class="btn ghost danger-text" id="d-unbaseline" hidden>Remove from baseline</button>
    </div>
  </div>
</aside>

<div class="toast" id="toast" hidden></div>
<script src="/static/app.js"></script>
</body>
</html>
"""

_STYLE_CSS = """/* Itadori ops console — dark, precise, alive */
:root {
  --bg: #07090d;
  --panel: #0d1219;
  --panel-2: #111826;
  --line: #1c2534;
  --line-bright: #2a3a52;
  --text: #dbe4f0;
  --dim: #7a8aa0;
  --faint: #4a5a70;
  --accent: #6ee7ff;
  --confirmed: #ff5d73;
  --inconclusive: #fbbf24;
  --rejected: #4ade80;
  --error: #c084fc;
  --candidate: #60a5fa;
  --mono: ui-monospace, "Cascadia Code", "JetBrains Mono", Consolas, monospace;
}
* { box-sizing: border-box; margin: 0; }
html, body { height: 100%; }
body {
  background: var(--bg);
  color: var(--text);
  font: 14px/1.55 ui-sans-serif, system-ui, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
  overflow-x: hidden;
}
.bg-grid {
  position: fixed; inset: 0; pointer-events: none; z-index: 0;
  background-image:
    linear-gradient(rgba(110,231,255,.025) 1px, transparent 1px),
    linear-gradient(90deg, rgba(110,231,255,.025) 1px, transparent 1px);
  background-size: 44px 44px;
  mask-image: radial-gradient(ellipse 90% 70% at 50% 0%, black, transparent 85%);
}

/* ---------------- top bar ---------------- */
.topbar {
  position: sticky; top: 0; z-index: 40;
  display: flex; align-items: center; gap: 28px;
  padding: 0 24px; height: 58px;
  background: rgba(7,9,13,.82);
  backdrop-filter: blur(14px);
  border-bottom: 1px solid var(--line);
}
.brand { display: flex; align-items: baseline; gap: 10px; }
.brand-glyph {
  width: 12px; height: 12px; border-radius: 3px; align-self: center;
  background: var(--accent);
  box-shadow: 0 0 12px var(--accent), 0 0 30px rgba(110,231,255,.4);
  animation: glyph-pulse 3s ease-in-out infinite;
}
@keyframes glyph-pulse { 50% { opacity: .55; box-shadow: 0 0 4px var(--accent); } }
.brand-name { font-weight: 800; letter-spacing: .22em; font-size: 15px; }
.brand-sub { color: var(--dim); font-size: 12px; letter-spacing: .08em; }

.tabs { display: flex; gap: 4px; flex: 1; }
.tab {
  display: flex; align-items: center; gap: 8px;
  background: none; border: 1px solid transparent; color: var(--dim);
  font: inherit; font-size: 13px; padding: 7px 14px; border-radius: 8px;
  cursor: pointer; transition: all .18s ease;
}
.tab:hover { color: var(--text); background: var(--panel-2); }
.tab.on { color: var(--accent); background: rgba(110,231,255,.07); border-color: rgba(110,231,255,.25); }
.kbd {
  font: 10px var(--mono); color: var(--faint);
  border: 1px solid var(--line); border-radius: 4px; padding: 1px 5px;
}
.tab.on .kbd { color: var(--accent); border-color: rgba(110,231,255,.35); }
.tab-badge {
  background: var(--accent); color: #04202b; font: 700 10px var(--mono);
  border-radius: 99px; padding: 1px 7px; margin-left: 6px;
}

.top-right { display: flex; align-items: center; gap: 10px; }
.clock { font: 12px var(--mono); color: var(--dim); }
.live-dot {
  width: 8px; height: 8px; border-radius: 50%; background: var(--rejected);
  box-shadow: 0 0 8px var(--rejected);
}
.live-dot.busy { background: var(--inconclusive); box-shadow: 0 0 8px var(--inconclusive); }

/* ---------------- layout ---------------- */
main { position: relative; z-index: 1; max-width: 1440px; margin: 0 auto; padding: 26px 24px 60px; }
.view { display: none; animation: view-in .3s ease; }
.view.on { display: block; }
@keyframes view-in { from { opacity: 0; transform: translateY(8px); } }

/* ---------------- stat cards ---------------- */
.stat-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 22px; }
.stat-card {
  background: linear-gradient(160deg, var(--panel-2), var(--panel));
  border: 1px solid var(--line); border-radius: 14px; padding: 18px 20px;
  animation: card-in .45s ease backwards;
  animation-delay: calc(var(--i) * 70ms);
  transition: border-color .2s, transform .2s;
}
.stat-card:hover { border-color: var(--line-bright); transform: translateY(-2px); }
@keyframes card-in { from { opacity: 0; transform: translateY(14px) scale(.98); } }
.stat-label { color: var(--dim); font-size: 12px; letter-spacing: .06em; text-transform: uppercase; }
.stat-value { font: 800 34px/1.2 var(--mono); margin: 6px 0 2px; }
.stat-card.danger .stat-value { color: var(--confirmed); text-shadow: 0 0 24px rgba(255,93,115,.35); }
.stat-card.ok .stat-value { color: var(--rejected); }
.stat-card.warn .stat-value { color: var(--inconclusive); }
.stat-foot { color: var(--faint); font-size: 12px; }

/* ---------------- panels ---------------- */
.panel-grid { display: grid; grid-template-columns: 340px 1fr 1fr; gap: 14px; }
.panel {
  background: linear-gradient(170deg, var(--panel-2), var(--panel));
  border: 1px solid var(--line); border-radius: 14px; padding: 18px 20px;
}
.panel-head { display: flex; align-items: baseline; justify-content: space-between; margin-bottom: 14px; gap: 10px; }
.panel-head h2 { font-size: 14px; font-weight: 700; letter-spacing: .04em; }
.panel-hint { color: var(--faint); font-size: 11px; text-align: right; }

/* donut */
.donut-wrap { display: flex; align-items: center; gap: 18px; }
#donut { flex: none; }
.donut-legend { display: flex; flex-direction: column; gap: 7px; font-size: 12.5px; }
.legend-row { display: flex; align-items: center; gap: 8px; color: var(--dim); }
.legend-swatch { width: 10px; height: 10px; border-radius: 3px; }
.legend-row b { color: var(--text); font-family: var(--mono); margin-left: auto; padding-left: 14px; }

/* phases */
.phases { display: flex; flex-direction: column; gap: 10px; }
.phase-row { display: grid; grid-template-columns: 170px 1fr auto; gap: 12px; align-items: center; font-size: 12.5px; }
.phase-name { color: var(--dim); font-family: var(--mono); font-size: 11.5px; }
.phase-bar { height: 7px; background: var(--bg); border-radius: 99px; overflow: hidden; }
.phase-fill { height: 100%; border-radius: 99px; background: linear-gradient(90deg, var(--accent), #4f8fff); width: 0; transition: width .9s cubic-bezier(.2,.8,.2,1); }
.phase-count { font-family: var(--mono); color: var(--dim); font-size: 11.5px; }

/* activity */
.activity { display: flex; flex-direction: column; }
.act-row {
  display: flex; align-items: center; gap: 12px; padding: 9px 4px;
  border-bottom: 1px solid var(--line); cursor: pointer; border-radius: 6px;
  transition: background .15s;
}
.act-row:hover { background: rgba(110,231,255,.04); }
.act-row:last-child { border-bottom: 0; }
.act-dot { width: 7px; height: 7px; border-radius: 50%; flex: none; }
.act-main { flex: 1; min-width: 0; }
.act-target { font-family: var(--mono); font-size: 12.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.act-time { color: var(--faint); font-size: 11px; }
.act-count { font: 700 12px var(--mono); }

/* ---------------- runs view ---------------- */
.runs-layout { display: grid; grid-template-columns: 330px 1fr; gap: 16px; align-items: start; }
.runs-side { position: sticky; top: 82px; }
.search-wrap {
  display: flex; align-items: center; gap: 8px;
  background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 0 12px; margin-bottom: 12px; transition: border-color .2s;
}
.search-wrap:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(110,231,255,.12); }
.search-wrap .icon { width: 14px; height: 14px; color: var(--faint); flex: none; }
.search-wrap input {
  flex: 1; background: none; border: 0; outline: 0; color: var(--text);
  font: 13px var(--mono); padding: 10px 0;
}
.search-wrap input::placeholder { color: var(--faint); }
.search-wrap.slim { margin: 0; flex: 1; max-width: 320px; }

.runs-list { display: flex; flex-direction: column; gap: 6px; max-height: calc(100vh - 170px); overflow-y: auto; padding-right: 4px; }
.run-item {
  background: var(--panel); border: 1px solid var(--line); border-radius: 11px;
  padding: 11px 14px; cursor: pointer; transition: all .16s ease;
  animation: card-in .3s ease backwards;
}
.run-item:hover { border-color: var(--line-bright); transform: translateX(3px); }
.run-item.active { border-color: var(--accent); background: rgba(110,231,255,.05); box-shadow: -3px 0 0 var(--accent); }
.run-item .rid { font: 700 12.5px var(--mono); color: var(--accent); }
.run-item .rtgt { font-size: 13px; margin: 2px 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.run-item .rmeta { color: var(--faint); font-size: 11px; font-family: var(--mono); }
.run-item .rcounts { display: flex; gap: 8px; margin-top: 6px; }
.mini-chip { font: 700 10.5px var(--mono); padding: 1px 7px; border-radius: 99px; background: var(--bg); border: 1px solid var(--line); color: var(--dim); }
.mini-chip.c { color: var(--confirmed); border-color: rgba(255,93,115,.3); }
.mini-chip.r { color: var(--rejected); border-color: rgba(74,222,128,.3); }

/* run detail */
.run-detail { background: var(--panel); border: 1px solid var(--line); border-radius: 14px; min-height: 480px; padding: 20px 22px; }
.empty-state { text-align: center; padding: 90px 20px; color: var(--dim); }
.empty-glyph { font-size: 44px; color: var(--accent); opacity: .5; margin-bottom: 12px; animation: glyph-pulse 3s infinite; }
.empty-state .dim { color: var(--faint); font-size: 12.5px; }

.run-head { display: flex; justify-content: space-between; align-items: start; gap: 14px; margin-bottom: 10px; }
.run-id { font: 800 19px var(--mono); color: var(--accent); }
.run-targets { color: var(--dim); font-size: 13px; margin-top: 3px; font-family: var(--mono); }
.targets-detail { margin: 0 0 12px; color: var(--dim); font-size: 12px; }
.targets-detail summary { cursor: pointer; font-family: var(--mono); color: var(--faint); }
.targets-detail summary:hover { color: var(--accent); }
.targets-detail ul { margin: 8px 0 0; padding-left: 20px; font-family: var(--mono); font-size: 11.5px; max-height: 180px; overflow-y: auto; }

.chip-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 16px; }
.chip {
  font: 700 12px var(--mono); padding: 4px 12px; border-radius: 99px;
  border: 1px solid var(--line); background: var(--bg); color: var(--dim);
}
.chip.confirmed { color: var(--confirmed); border-color: rgba(255,93,115,.4); }
.chip.rejected { color: var(--rejected); border-color: rgba(74,222,128,.35); }
.chip.inconclusive { color: var(--inconclusive); border-color: rgba(251,191,36,.35); }
.chip.error { color: var(--error); border-color: rgba(192,132,252,.35); }
.chip.candidate { color: var(--candidate); border-color: rgba(96,165,250,.35); }

.findings-toolbar { display: flex; gap: 10px; margin-bottom: 12px; }
select {
  background: var(--panel-2); color: var(--text); border: 1px solid var(--line);
  border-radius: 9px; font: 12.5px var(--mono); padding: 8px 10px; outline: 0; cursor: pointer;
}
select:focus { border-color: var(--accent); }

.findings-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.findings-table th {
  text-align: left; color: var(--faint); font-size: 11px; letter-spacing: .08em;
  text-transform: uppercase; padding: 8px 10px; border-bottom: 1px solid var(--line);
  cursor: pointer; user-select: none; white-space: nowrap;
}
.findings-table th:hover { color: var(--accent); }
.findings-table th.sorted::after { content: " ↓"; color: var(--accent); }
.findings-table th.sorted.desc::after { content: " ↑"; }
.findings-table td { padding: 9px 10px; border-bottom: 1px solid rgba(28,37,52,.6); vertical-align: middle; }
.findings-table tbody tr { cursor: pointer; transition: background .12s; }
.findings-table tbody tr:hover { background: rgba(110,231,255,.045); }
.rationale-cell { color: var(--dim); font-size: 12.5px; max-width: 380px; }
.mono { font-family: var(--mono); font-size: 12px; }

.pill { font: 700 10.5px var(--mono); letter-spacing: .05em; padding: 3px 9px; border-radius: 99px; text-transform: uppercase; }
.pill.confirmed { color: var(--confirmed); background: rgba(255,93,115,.12); }
.pill.rejected { color: var(--rejected); background: rgba(74,222,128,.1); }
.pill.inconclusive { color: var(--inconclusive); background: rgba(251,191,36,.1); }
.pill.error { color: var(--error); background: rgba(192,132,252,.12); }
.pill.candidate { color: var(--candidate); background: rgba(96,165,250,.12); }

.sev-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; }
.sev-dot.critical { background: #ff2d55; box-shadow: 0 0 8px #ff2d55; }
.sev-dot.high { background: var(--confirmed); box-shadow: 0 0 8px var(--confirmed); }
.sev-dot.medium { background: var(--inconclusive); }
.sev-dot.low { background: var(--candidate); }
.sev-dot.none { background: var(--faint); }

.table-foot { color: var(--faint); font: 11.5px var(--mono); padding: 10px 2px; }

/* ---------------- jobs ---------------- */
.launch-panel { max-width: 640px; margin-bottom: 18px; }
.launch-row { display: flex; gap: 10px; }
.launch-row select { flex: 1; }
.btn {
  font: 700 13px ui-sans-serif, system-ui, sans-serif; border-radius: 10px;
  padding: 9px 18px; cursor: pointer; border: 1px solid var(--line);
  background: var(--panel-2); color: var(--text); transition: all .16s ease;
}
.btn:hover { border-color: var(--line-bright); transform: translateY(-1px); }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #04202b; box-shadow: 0 4px 22px rgba(110,231,255,.25); }
.btn.primary:hover { box-shadow: 0 4px 30px rgba(110,231,255,.45); }
.btn.ghost { background: none; }
.btn.danger-text { color: var(--confirmed); }
.btn:disabled { opacity: .45; cursor: default; transform: none; }

.jobs-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(420px, 1fr)); gap: 14px; }
.job-card { background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; animation: card-in .3s ease backwards; }
.job-card.running { border-color: rgba(251,191,36,.4); }
.job-head { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
.job-id { font: 700 13px var(--mono); color: var(--accent); }
.job-status { margin-left: auto; font: 700 11px var(--mono); text-transform: uppercase; letter-spacing: .08em; }
.job-status.running { color: var(--inconclusive); }
.job-status.running::before { content: "●"; margin-right: 6px; animation: glyph-pulse 1.2s infinite; }
.job-status.finished { color: var(--rejected); }
.job-status.exit { color: var(--confirmed); }
.job-meta { color: var(--faint); font: 11.5px var(--mono); margin-bottom: 10px; }
.job-log {
  background: #04060a; border: 1px solid var(--line); border-radius: 9px;
  font: 11px/1.6 var(--mono); color: #5a7a68; padding: 10px 12px;
  max-height: 150px; overflow-y: auto; white-space: pre-wrap; word-break: break-all;
}

/* ---------------- baseline ---------------- */
#baseline-list { display: flex; flex-direction: column; }
.base-row { display: flex; align-items: center; gap: 12px; padding: 10px 4px; border-bottom: 1px solid var(--line); }
.base-row:last-child { border: 0; }
.base-fp { font: 11.5px var(--mono); color: var(--dim); flex: 1; overflow: hidden; text-overflow: ellipsis; }
.base-reason { color: var(--faint); font-size: 12px; }

/* ---------------- drawer ---------------- */
.drawer-backdrop {
  position: fixed; inset: 0; background: rgba(2,4,8,.6); backdrop-filter: blur(3px);
  z-index: 50; animation: fade-in .2s ease;
}
.drawer-backdrop[hidden] { display: none; }
@keyframes fade-in { from { opacity: 0; } }
.drawer {
  position: fixed; top: 0; right: 0; bottom: 0; width: min(560px, 92vw); z-index: 51;
  background: var(--panel); border-left: 1px solid var(--line-bright);
  box-shadow: -30px 0 80px rgba(0,0,0,.5);
  animation: drawer-in .28s cubic-bezier(.2,.9,.25,1);
  display: flex; flex-direction: column;
}
.drawer[hidden] { display: none; }
@keyframes drawer-in { from { transform: translateX(60px); opacity: 0; } }
.drawer-head {
  display: flex; align-items: center; justify-content: space-between;
  padding: 16px 20px; border-bottom: 1px solid var(--line);
}
.drawer-head > div { display: flex; align-items: center; gap: 10px; }
.drawer-title { font: 700 15px var(--mono); }
.drawer-close {
  background: none; border: 1px solid var(--line); color: var(--dim);
  width: 32px; height: 32px; border-radius: 8px; cursor: pointer; font-size: 13px;
  transition: all .15s;
}
.drawer-close:hover { color: var(--text); border-color: var(--line-bright); }
.drawer-body { padding: 18px 20px; overflow-y: auto; flex: 1; }
.drawer-rationale { font-size: 13.5px; margin-bottom: 14px; }
.drawer-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 8px 16px; font: 11.5px var(--mono); color: var(--dim); margin-bottom: 16px; }
.drawer-meta b { color: var(--text); font-weight: 600; display: block; }
.drawer-body h3 { font-size: 12px; text-transform: uppercase; letter-spacing: .1em; color: var(--faint); margin: 16px 0 8px; }
.evidence-card { background: #04060a; border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; margin-bottom: 10px; }
.evidence-kind { font: 700 11px var(--mono); color: var(--accent); margin-bottom: 6px; }
.evidence-card pre { font: 11px/1.6 var(--mono); color: #8fa8c0; white-space: pre-wrap; word-break: break-word; max-height: 260px; overflow-y: auto; }
.vote-row { display: flex; align-items: center; gap: 10px; font: 12px var(--mono); padding: 7px 10px; border: 1px solid var(--line); border-radius: 8px; margin-bottom: 6px; }
.vote-row .vname { color: var(--text); font-weight: 700; }
.vote-row .vdetail { color: var(--faint); font-size: 11px; flex: 1; }
.vote-pass { color: var(--rejected); }
.vote-fail { color: var(--confirmed); }
.drawer-actions { display: flex; gap: 10px; margin-top: 18px; }

/* ---------------- toast ---------------- */
.toast {
  position: fixed; bottom: 26px; left: 50%; transform: translateX(-50%);
  background: var(--panel-2); border: 1px solid var(--line-bright); color: var(--text);
  padding: 11px 22px; border-radius: 99px; font-size: 13px; z-index: 60;
  box-shadow: 0 10px 40px rgba(0,0,0,.5);
  animation: toast-in .25s cubic-bezier(.2,.9,.3,1.2);
}
.toast[hidden] { display: none; }
@keyframes toast-in { from { transform: translate(-50%, 16px); opacity: 0; } }

/* scrollbars */
::-webkit-scrollbar { width: 9px; height: 9px; }
::-webkit-scrollbar-thumb { background: var(--line-bright); border-radius: 99px; border: 2px solid var(--bg); }
::-webkit-scrollbar-track { background: transparent; }

@media (max-width: 1100px) {
  .panel-grid { grid-template-columns: 1fr; }
  .stat-row { grid-template-columns: repeat(2, 1fr); }
  .runs-layout { grid-template-columns: 1fr; }
  .runs-side { position: static; }
}
"""

_APP_JS = """/* Itadori ops console */
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const TOKEN = new URLSearchParams(location.search).get('token');
const qs = () => TOKEN ? 'token=' + encodeURIComponent(TOKEN) : '';
const api = (p) => fetch(p + (p.includes('?') ? '&' : '?') + qs())
  .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); });
const post = (p, body) => fetch(p + (p.includes('?') ? '&' : '?') + qs(), {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Challenger-Client': 'challenger-dashboard' },
  body: JSON.stringify(body || {}),
}).then(async r => { const d = await r.json().catch(() => ({})); if (!r.ok) throw new Error(d.error || r.status); return d; });

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
const STATUS_ORDER = { confirmed: 0, candidate: 1, inconclusive: 2, error: 3, rejected: 4 };
const SEV_COLORS = { critical: '#ff2d55', high: '#ff5d73', medium: '#fbbf24', low: '#60a5fa', informational: '#7a8aa0' };

const state = {
  runs: [], run: null, findings: [], baseline: new Set(),
  view: 'overview', sort: { k: 'status', dir: 1 },
  jobTimer: null, refreshTimer: null,
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function hostOf(url) { try { return new URL(url).host; } catch { return url || '(unknown)'; } }
function timeAgo(iso) {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(t._h);
  t._h = setTimeout(() => { t.hidden = true; }, 2800);
}

/* count-up animation for stat values */
function countUp(el, target) {
  const start = parseInt(el.dataset.v || '0', 10);
  if (start === target) { el.textContent = target; return; }
  const t0 = performance.now(), dur = 600;
  (function tick(t) {
    const p = Math.min(1, (t - t0) / dur);
    el.textContent = Math.round(start + (target - start) * (1 - Math.pow(1 - p, 3)));
    if (p < 1) requestAnimationFrame(tick);
  })(t0);
  el.dataset.v = target;
}

/* ---------------- navigation ---------------- */
function showView(name) {
  state.view = name;
  $$('.view').forEach(v => v.classList.toggle('on', v.id === 'view-' + name));
  $$('.tab').forEach(t => t.classList.toggle('on', t.dataset.view === name));
  if (name === 'jobs') startJobPolling(); else stopJobPolling();
}
$('#tabs').addEventListener('click', e => {
  const tab = e.target.closest('.tab');
  if (tab) showView(tab.dataset.view);
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeDrawer();
  if (e.target.matches('input, select, textarea')) return;
  if (e.key === '/') { e.preventDefault(); const s = state.view === 'runs' ? $('#finding-search') : $('#run-search'); if (s) s.focus(); }
  const views = { 1: 'overview', 2: 'runs', 3: 'jobs', 4: 'baseline' };
  if (views[e.key]) showView(views[e.key]);
});

/* ---------------- data loading ---------------- */
async function loadAll(keepRun) {
  $('#live-dot').classList.add('busy');
  try {
    const [runsData, baseData] = await Promise.all([api('/api/runs'), api('/api/baseline')]);
    state.runs = runsData.runs;
    state.baseline = new Set(baseData.entries.map(e => e.fingerprint));
    renderRuns();
    renderOverview();
    if (state.view === 'baseline') renderBaseline(baseData.entries);
    if (keepRun && state.run) await selectRun(state.run.run_id, true);
  } catch (e) {
    toast('API error: ' + e.message);
  } finally {
    $('#live-dot').classList.remove('busy');
  }
}

/* ---------------- overview ---------------- */
async function renderOverview() {
  const runs = state.runs;
  let confirmed = 0, rejected = 0, review = 0;
  const statusTotals = {};
  let bestRun = null, bestConfirmed = -1;
  runs.forEach(r => {
    const c = r.counts_by_status || {};
    confirmed += c.confirmed || 0;
    rejected += c.rejected || 0;
    review += (c.inconclusive || 0) + (c.error || 0);
    Object.entries(c).forEach(([s, n]) => { statusTotals[s] = (statusTotals[s] || 0) + n; });
    if ((c.confirmed || 0) > bestConfirmed) { bestConfirmed = c.confirmed || 0; bestRun = r; }
  });
  countUp($('#stat-runs'), runs.length);
  countUp($('#stat-confirmed'), confirmed);
  countUp($('#stat-rejected'), rejected);
  countUp($('#stat-inconclusive'), review);
  const latest = runs[0];
  $('#stat-runs-foot').textContent = latest ? `latest ${timeAgo(latest.started_at)}` : 'no runs yet';

  const act = $('#activity');
  act.innerHTML = runs.slice(0, 8).map(r => {
    const c = r.counts_by_status || {};
    const bad = (c.confirmed || 0) > 0;
    return `<div class="act-row" data-run="${esc(r.run_id)}">
      <span class="act-dot" style="background:${bad ? 'var(--confirmed)' : 'var(--rejected)'}"></span>
      <div class="act-main">
        <div class="act-target">${esc(r.targets_scanned && r.targets_scanned[0] ? hostOf(r.targets_scanned[0]) : '(no targets)')}</div>
        <div class="act-time">${esc(r.run_id)} · ${timeAgo(r.started_at)}</div>
      </div>
      <span class="act-count" style="color:${bad ? 'var(--confirmed)' : 'var(--rejected)'}">${bad ? (c.confirmed + ' confirmed') : 'clean'}</span>
    </div>`;
  }).join('') || '<p class="dim" style="padding:12px 4px">No scans yet — launch one from Scan jobs.</p>';
  act.querySelectorAll('.act-row').forEach(row => {
    row.onclick = () => { showView('runs'); selectRun(row.dataset.run); };
  });

  const ph = $('#phases');
  const maxS = Math.max(1, ...Object.values(statusTotals));
  const STATUS_BAR = { confirmed: 'var(--confirmed)', candidate: 'var(--candidate)', inconclusive: 'var(--inconclusive)', error: 'var(--error)', rejected: 'var(--rejected)' };
  ph.innerHTML = Object.entries(statusTotals)
    .sort((a, b) => (STATUS_ORDER[a[0]] ?? 9) - (STATUS_ORDER[b[0]] ?? 9))
    .map(([name, n]) =>
      `<div class="phase-row">
         <span class="phase-name">${esc(name)}</span>
         <div class="phase-bar"><div class="phase-fill" data-w="${(n / maxS * 100).toFixed(1)}" style="background:${STATUS_BAR[name] || 'var(--accent)'}"></div></div>
         <span class="phase-count">${n}</span>
       </div>`).join('') || '<p class="dim">no findings yet</p>';
  requestAnimationFrame(() => $$('.phase-fill').forEach(f => { f.style.width = f.dataset.w + '%'; }));

  if (bestRun && bestConfirmed > 0) loadDonut(bestRun.run_id);
  else drawDonut({});
}

async function loadDonut(runId) {
  try {
    const d = await api(`/api/run/${encodeURIComponent(runId)}/findings?status=confirmed`);
    const bySev = {};
    d.findings.forEach(f => { const s = f.severity || 'informational'; bySev[s] = (bySev[s] || 0) + 1; });
    drawDonut(bySev);
  } catch { drawDonut({}); }
}

function drawDonut(bySev) {
  const canvas = $('#donut');
  const ctx = canvas.getContext('2d');
  const entries = Object.entries(bySev).sort((a, b) => (SEV_ORDER[a[0]] ?? 9) - (SEV_ORDER[b[0]] ?? 9));
  const total = entries.reduce((a, [, n]) => a + n, 0);
  const t0 = performance.now(), dur = 800;
  (function frame(t) {
    const prog = Math.min(1, (t - t0) / dur);
    const eased = 1 - Math.pow(1 - prog, 3);
    ctx.clearRect(0, 0, 220, 220);
    const cx = 110, cy = 110, r = 84, w = 26;
    let angle = -Math.PI / 2;
    entries.forEach(([sev, n]) => {
      const sweep = (n / Math.max(1, total)) * Math.PI * 2 * eased;
      ctx.beginPath();
      ctx.arc(cx, cy, r, angle, angle + sweep);
      ctx.strokeStyle = SEV_COLORS[sev] || '#7a8aa0';
      ctx.lineWidth = w;
      ctx.lineCap = 'butt';
      ctx.stroke();
      angle += sweep;
    });
    ctx.fillStyle = '#dbe4f0';
    ctx.font = '800 30px ui-monospace, monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(String(Math.round(total * eased)), cx, cy - 8);
    ctx.fillStyle = '#4a5a70';
    ctx.font = '11px ui-monospace, monospace';
    ctx.fillText('confirmed', cx, cy + 16);
    if (prog < 1) requestAnimationFrame(frame);
  })(t0);
  $('#donut-legend').innerHTML = entries.map(([sev, n]) =>
    `<div class="legend-row"><span class="legend-swatch" style="background:${SEV_COLORS[sev] || '#7a8aa0'}"></span>${esc(sev)}<b>${n}</b></div>`
  ).join('') || '<span class="dim">no confirmed findings</span>';
}

/* ---------------- runs ---------------- */
function renderRuns() {
  const f = ($('#run-search').value || '').toLowerCase();
  const el = $('#runs-list');
  el.innerHTML = '';
  state.runs
    .filter(r => !f || r.run_id.toLowerCase().includes(f) || (r.targets_scanned || []).join(' ').toLowerCase().includes(f))
    .forEach((r, i) => {
      const c = r.counts_by_status || {};
      const target = (r.targets_scanned && r.targets_scanned.length) ? hostOf(r.targets_scanned[0]) : '(no targets)';
      const d = document.createElement('div');
      d.className = 'run-item' + (state.run && state.run.run_id === r.run_id ? ' active' : '');
      d.style.animationDelay = (i * 30) + 'ms';
      d.innerHTML = `<div class="rid">${esc(r.run_id)}</div>
        <div class="rtgt">${esc(target)}${r.targets_scanned.length > 1 ? ' +' + (r.targets_scanned.length - 1) : ''}</div>
        <div class="rmeta">${timeAgo(r.started_at)} · ${r.targets_scanned.length} targets</div>
        <div class="rcounts">
          <span class="mini-chip c">✚ ${c.confirmed || 0}</span>
          <span class="mini-chip r">✓ ${c.rejected || 0}</span>
          ${(c.error || 0) ? `<span class="mini-chip">⚠ ${c.error}</span>` : ''}
        </div>`;
      d.onclick = () => selectRun(r.run_id);
      el.appendChild(d);
    });
}

async function selectRun(runId, silent) {
  const meta = state.runs.find(r => r.run_id === runId);
  try {
    const d = await api(`/api/run/${encodeURIComponent(runId)}/findings`);
    state.run = meta || { run_id: runId };
    state.findings = d.findings;
    renderRuns();
    renderRunDetail();
  } catch (e) { if (!silent) toast('run load failed: ' + e.message); }
}

function renderRunDetail() {
  const r = state.run;
  if (!r) return;
  $('#run-empty').hidden = true;
  $('#run-content').hidden = false;
  $('#run-id').textContent = r.run_id;
  const targets = r.targets_scanned || [];
  $('#run-targets').textContent = targets.length ? hostOf(targets[0]) + (targets.length > 1 ? ` +${targets.length - 1} more` : '') : '';
  const td = $('#run-targets-detail');
  if (targets.length > 1) {
    td.style.display = '';
    td.querySelector('summary').textContent = `targets scanned (${targets.length})`;
    td.querySelector('ul').innerHTML = targets.map(t => `<li>${esc(t)}</li>`).join('');
  } else { td.style.display = 'none'; }

  const counts = {};
  state.findings.forEach(f => { counts[f.status] = (counts[f.status] || 0) + 1; });
  $('#run-chips').innerHTML = Object.entries(counts)
    .sort((a, b) => (STATUS_ORDER[a[0]] ?? 9) - (STATUS_ORDER[b[0]] ?? 9))
    .map(([s, n]) => `<span class="chip ${s}">${s} ${n}</span>`).join('');

  // populate filters
  const statuses = [...new Set(state.findings.map(f => f.status))].sort((a, b) => (STATUS_ORDER[a] ?? 9) - (STATUS_ORDER[b] ?? 9));
  $('#f-status').innerHTML = '<option value="">all statuses</option>' + statuses.map(s => `<option>${esc(s)}</option>`).join('');
  const sevs = [...new Set(state.findings.map(f => f.severity).filter(Boolean))].sort((a, b) => (SEV_ORDER[a] ?? 9) - (SEV_ORDER[b] ?? 9));
  $('#f-severity').innerHTML = '<option value="">all severities</option>' + sevs.map(s => `<option>${esc(s)}</option>`).join('');
  renderFindingsTable();
}

function renderFindingsTable() {
  const q = ($('#finding-search').value || '').toLowerCase();
  const fs = $('#f-status').value, fv = $('#f-severity').value;
  let rows = state.findings.filter(f =>
    (!fs || f.status === fs) && (!fv || f.severity === fv) &&
    (!q || (f.rule_id + ' ' + f.check + ' ' + (f.rationale || '')).toLowerCase().includes(q))
  );
  const { k, dir } = state.sort;
  rows.sort((a, b) => {
    let va, vb;
    if (k === 'status') { va = STATUS_ORDER[a.status] ?? 9; vb = STATUS_ORDER[b.status] ?? 9; }
    else if (k === 'severity') { va = SEV_ORDER[a.severity] ?? 9; vb = SEV_ORDER[b.severity] ?? 9; }
    else { va = String(a[k] || ''); vb = String(b[k] || ''); }
    return (va < vb ? -1 : va > vb ? 1 : 0) * dir;
  });
  $$('.findings-table th').forEach(th => {
    th.classList.toggle('sorted', th.dataset.sort === k);
    th.classList.toggle('desc', th.dataset.sort === k && dir === -1);
  });
  const tb = $('#findings-body');
  tb.innerHTML = '';
  rows.slice(0, 300).forEach(f => {
    const tr = document.createElement('tr');
    const inBaseline = state.baseline.has(f.fingerprint);
    tr.innerHTML = `<td><span class="pill ${esc(f.status)}">${esc(f.status)}</span></td>
      <td>${f.severity ? `<span class="sev-dot ${esc(f.severity)}" title="${esc(f.severity)}"></span>` : '<span class="sev-dot none"></span>'}</td>
      <td class="mono">${esc(f.rule_id)}${inBaseline ? ' <span class="mini-chip">baseline</span>' : ''}</td>
      <td class="mono" style="color:var(--dim)">${esc(f.check)}</td>
      <td class="rationale-cell">${esc((f.rationale || '').slice(0, 140))}${(f.rationale || '').length > 140 ? '…' : ''}</td>`;
    tr.onclick = () => openFinding(f.id || f.fingerprint);
    tb.appendChild(tr);
  });
  $('#table-foot').textContent = `${rows.length} of ${state.findings.length} findings${rows.length > 300 ? ' (showing first 300)' : ''}`;
}

$$('.findings-table th[data-sort]').forEach(th => th.onclick = () => {
  const k = th.dataset.sort;
  if (state.sort.k === k) state.sort.dir *= -1; else state.sort = { k, dir: 1 };
  renderFindingsTable();
});
$('#finding-search').addEventListener('input', renderFindingsTable);
$('#f-status').addEventListener('change', renderFindingsTable);
$('#f-severity').addEventListener('change', renderFindingsTable);
$('#run-search').addEventListener('input', renderRuns);

$('#accept-run').onclick = async () => {
  if (!state.run) return;
  try {
    const d = await post('/api/baseline/accept-run', { run_id: state.run.run_id });
    toast(`Accepted ${d.accepted} findings into baseline`);
    loadAll(true);
  } catch (e) { toast('accept failed: ' + e.message); }
};

/* ---------------- drawer ---------------- */
async function openFinding(fid) {
  try {
    const f = await api('/api/finding/' + encodeURIComponent(fid));
    $('#d-status').textContent = f.status;
    $('#d-status').className = 'pill ' + f.status;
    $('#d-sev').className = 'sev-dot ' + (f.severity || 'none');
    $('#d-rule').textContent = f.rule_id;
    $('#d-rationale').textContent = f.rationale || '';
    $('#d-meta').innerHTML = [
      ['finding', f.id], ['fingerprint', (f.fingerprint || '').slice(0, 24) + '…'],
      ['check', f.check], ['reason', f.reason_code],
      ['origin', f.target_origin], ['phase', f.kill_chain_phase || '—'],
      ['predicate', f.verification_predicate], ['time', (f.timestamp || '').slice(0, 19).replace('T', ' ') + ' UTC'],
    ].map(([k, v]) => `<span><b>${esc(k)}</b>${esc(v ?? '—')}</span>`).join('');

    // refute votes, when present in evidence
    const votesBox = $('#d-votes');
    const votes = [];
    (f.observations || []).forEach(o => {
      if (o.evidence && Array.isArray(o.evidence.refute_votes)) votes.push(...o.evidence.refute_votes);
    });
    votesBox.innerHTML = votes.length
      ? '<h3>Verification protocol — refute votes</h3>' + votes.map(v =>
        `<div class="vote-row"><span class="${v.reproduced_signal ? 'vote-fail' : 'vote-pass'}">${v.reproduced_signal ? '✗' : '✓'}</span>
         <span class="vname">${esc(v.name)}</span><span class="vdetail">${esc(v.detail)}</span></div>`).join('')
      : '';

    $('#d-evidence').innerHTML = (f.observations || []).map(o =>
      `<div class="evidence-card"><div class="evidence-kind">${esc(o.kind)}</div><pre>${esc(JSON.stringify(o.evidence, null, 2))}</pre></div>`
    ).join('') || '<p class="dim">no evidence attached</p>';

    $('#d-unbaseline').hidden = !state.baseline.has(f.fingerprint);
    $('#d-accept').onclick = async () => {
      try {
        await post('/api/baseline/accept', { finding_id: f.id });
        toast('finding accepted into baseline');
        closeDrawer(); loadAll(true);
      } catch (e) { toast('accept failed: ' + e.message); }
    };
    $('#d-unbaseline').onclick = async () => {
      try {
        await post('/api/baseline/remove', { fingerprint: f.fingerprint });
        toast('removed from baseline');
        closeDrawer(); loadAll(true);
      } catch (e) { toast('remove failed: ' + e.message); }
    };

    $('#drawer').hidden = false;
    $('#drawer-backdrop').hidden = false;
  } catch (e) { toast('finding load failed: ' + e.message); }
}
function closeDrawer() {
  $('#drawer').hidden = true;
  $('#drawer-backdrop').hidden = true;
}
$('#drawer-close').onclick = closeDrawer;
$('#drawer-backdrop').onclick = closeDrawer;

/* ---------------- jobs ---------------- */
async function loadConfigs() {
  try {
    const d = await api('/api/configs');
    $('#config-select').innerHTML = d.configs.length
      ? d.configs.map(c => `<option>${esc(c)}</option>`).join('')
      : '<option value="">no config*.yaml found</option>';
  } catch { /* leave as-is */ }
}

$('#launch-btn').onclick = async () => {
  const cfg = $('#config-select').value;
  if (!cfg) return toast('no config selected');
  $('#launch-btn').disabled = true;
  try {
    const job = await post('/api/scan', { config: cfg });
    toast('scan launched: ' + job.job_id);
    renderJobs();
    startJobPolling();
  } catch (e) { toast('launch failed: ' + e.message); }
  finally { $('#launch-btn').disabled = false; }
};

async function renderJobs() {
  try {
    const d = await api('/api/scans');
    const running = d.jobs.filter(j => j.status === 'running').length;
    const badge = $('#jobs-badge');
    badge.hidden = running === 0;
    badge.textContent = running;
    $('#jobs-list').innerHTML = d.jobs.slice().reverse().map(j => {
      const stClass = j.status === 'running' ? 'running' : j.status === 'finished' ? 'finished' : 'exit';
      return `<div class="job-card ${stClass}">
        <div class="job-head"><span class="job-id">${esc(j.job_id)}</span>
          <span class="job-status ${stClass}">${esc(j.status)}</span></div>
        <div class="job-meta">${esc(j.config)} · elapsed <span class="elapsed" data-start="${j.started_epoch}">${j.elapsed_seconds}s</span></div>
        <div class="job-log">${esc(j.log_tail || '(no output yet)')}</div>
      </div>`;
    }).join('') || '<p class="dim">No scan jobs yet.</p>';
  } catch (e) { toast('jobs error: ' + e.message); }
}

function tickElapsed() {
  $$('.elapsed').forEach(el => {
    const start = parseFloat(el.dataset.start);
    if (start) el.textContent = Math.round((Date.now() / 1000 - start) * 10) / 10 + 's';
  });
}

function startJobPolling() {
  stopJobPolling();
  renderJobs();
  state.jobTimer = setInterval(() => { renderJobs(); tickElapsed(); }, 2000);
}
function stopJobPolling() {
  if (state.jobTimer) clearInterval(state.jobTimer);
  state.jobTimer = null;
}
setInterval(tickElapsed, 500);

/* ---------------- baseline ---------------- */
function renderBaseline(entries) {
  $('#baseline-list').innerHTML = entries.map(e =>
    `<div class="base-row">
       <span class="base-fp">${esc(e.fingerprint)}</span>
       <span class="base-reason">${esc(e.reason || '—')} · ${timeAgo(e.accepted_at)}</span>
       <button class="btn ghost danger-text" data-fp="${esc(e.fingerprint)}">Remove</button>
     </div>`).join('') || '<p class="dim" style="padding:8px 2px">Baseline is empty — accept findings from a run to build it.</p>';
  $$('#baseline-list button').forEach(b => b.onclick = async () => {
    try {
      await post('/api/baseline/remove', { fingerprint: b.dataset.fp });
      toast('baseline entry removed');
      loadAll();
    } catch (e) { toast('remove failed: ' + e.message); }
  });
}

/* ---------------- clock + boot ---------------- */
setInterval(() => {
  $('#clock').textContent = new Date().toISOString().slice(11, 19) + ' UTC';
}, 1000);

loadConfigs();
loadAll();
state.refreshTimer = setInterval(() => loadAll(true), 10000);
"""

_SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:"),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("X-Frame-Options", "DENY"),
]

_CONTENT_TYPES = {
    "/": ("text/html; charset=utf-8", _INDEX_HTML),
    "/static/style.css": ("text/css; charset=utf-8", _STYLE_CSS),
    "/static/app.js": ("application/javascript; charset=utf-8", _APP_JS),
}


class _DashboardHandler(BaseHTTPRequestHandler):
    storage: Storage  # set by make_server
    auth_token: str | None = None
    scan_jobs: ScanJobManager = None  # set by make_server

    server_version = "ChallengerDashboard/3.0"

    # ---- helpers ---------------------------------------------------------
    def _authorized(self) -> bool:
        if self.auth_token is None:
            return True
        header = self.headers.get("X-Challenger-Token", "")
        if header and hmac.compare_digest(header, self.auth_token):
            return True
        qs = parse_qs(urlsplit(self.path).query)
        token = qs.get("token", [""])[0]
        return bool(token) and hmac.compare_digest(token, self.auth_token)

    def _mutation_allowed(self) -> bool:
        # Custom header defeats cross-origin simple-request forgery (CORS
        # preflight would be required, and this server never answers one).
        return (
            self.headers.get("X-Challenger-Client", "") == _MUTATION_CLIENT_HEADER
        )

    def _send(self, body: str | bytes, content_type: str, status: int = 200) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, status: int = 200) -> None:
        self._send(json.dumps(obj, default=str), "application/json; charset=utf-8", status)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 64 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def log_message(self, fmt, *args):  # keep the console quiet
        return

    # ---- GET -------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        if not self._authorized():
            self._json({"error": "unauthorized"}, 401)
            return

        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        try:
            if path in _CONTENT_TYPES:
                ctype, body = _CONTENT_TYPES[path]
                self._send(body, ctype)
                return

            if path == "/api/runs":
                self._json({"runs": self.storage.list_runs()})
                return

            if path == "/api/baseline":
                self._json({"entries": self.storage.list_baseline()})
                return

            if path == "/api/configs":
                self._json({"configs": self.scan_jobs.available_configs()})
                return

            if path == "/api/scans":
                self._json({"jobs": self.scan_jobs.list()})
                return

            if path.startswith("/api/scan/"):
                if path.endswith("/report"):
                    job_id = unquote(path[len("/api/scan/"):-len("/report")])
                    self._api_scan_report(job_id, query)
                    return
                job = self.scan_jobs.describe(unquote(path[len("/api/scan/"):]))
                if job is None:
                    self._json({"error": "job not found"}, 404)
                    return
                self._json(job)
                return

            if path.startswith("/api/run/") and path.endswith("/findings"):
                run_id = unquote(path[len("/api/run/"):-len("/findings")])
                self._api_run_findings(run_id, query)
                return

            if path.startswith("/api/run/"):
                run_id = unquote(path[len("/api/run/"):])
                run = self.storage.get_run(run_id)
                if run is None:
                    self._json({"error": "run not found"}, 404)
                    return
                run = {k: v for k, v in run.items() if k not in ("findings", "observations")}
                self._json(run)
                return

            if path.startswith("/api/finding/"):
                self._api_finding(unquote(path[len("/api/finding/"):]))
                return

            self._json({"error": "not found"}, 404)
        except (sqlite3.Error, KeyError, ValueError) as exc:
            self._json({"error": type(exc).__name__}, 500)

    def _api_run_findings(self, run_id: str, query: dict[str, list[str]]):
        run = self.storage.get_run(run_id)
        if run is None:
            self._json({"error": "run not found"}, 404)
            return
        findings = run["findings"]
        status = query.get("status", [""])[0]
        severity = query.get("severity", [""])[0]
        check = query.get("check", [""])[0]
        if status:
            findings = [f for f in findings if f["status"] == status]
        if severity:
            findings = [f for f in findings if f["severity"] == severity]
        if check:
            findings = [f for f in findings if f["check"] == check]
        self._json({"run_id": run_id, "count": len(findings), "findings": findings})

    def _api_scan_report(self, job_id: str, query: dict[str, list[str]]):
        """Serve a finished scan job's report file (html/json/md/txt/pdf/sarif)."""
        fmt = (query.get("format") or ["html"])[0].lower()
        if fmt not in _REPORT_FORMATS:
            self._json({"error": f"unknown format '{fmt}'",
                        "formats": sorted(_REPORT_FORMATS)}, 400)
            return
        log_text = self.scan_jobs.job_log_text(job_id)
        if log_text is None:
            self._json({"error": "job not found"}, 404)
            return
        run_id = None
        progress = _parse_progress(log_text)
        if progress:
            run_id = progress.get("run_id")
        if run_id is None:
            m = _RUN_ID_RE.search(log_text)
            run_id = m.group(1) if m else None
        if run_id is None or not re.fullmatch(r"run-[0-9a-f]+", run_id):
            self._json({"error": "run id not available yet — scan still running "
                                 "or produced no report"}, 404)
            return
        ext, ctype = _REPORT_FORMATS[fmt]
        report_path = self.scan_jobs.report_dir() / f"scan-{run_id}{ext}"
        try:
            if not report_path.is_file():
                self._json({"error": f"no {fmt} report for {run_id} "
                                     f"(format may not be enabled in the scan config)"}, 404)
                return
            self._send(report_path.read_bytes(), ctype)
        except OSError:
            self._json({"error": "report unreadable"}, 500)

    def _api_finding(self, fid: str):
        finding = self.storage.get_finding_by_id_or_fingerprint(fid)
        if finding is None:
            self._json({"error": "finding not found"}, 404)
            return
        run = self.storage.get_run(finding["run_id"]) or {"observations": []}
        obs_by_id = {o["id"]: o for o in run["observations"]}
        finding = dict(finding)
        finding["observations"] = [
            obs_by_id[i] for i in finding["observation_ids"] if i in obs_by_id
        ]
        self._json(finding)

    # ---- POST (mutations) -------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        if not self._authorized():
            self._json({"error": "unauthorized"}, 401)
            return
        if not self._mutation_allowed():
            self._json({"error": "mutations require X-Challenger-Client header"}, 403)
            return

        path = urlsplit(self.path).path.rstrip("/")
        body = self._read_json_body()

        try:
            if path == "/api/baseline/accept-run":
                run_id = str(body.get("run_id", ""))
                if not run_id:
                    self._json({"error": "run_id required"}, 400)
                    return
                if self.storage.get_run(run_id) is None:
                    self._json({"error": "run not found"}, 404)
                    return
                accepted = self.storage.accept_baseline(run_id, reason=body.get("reason"))
                self._json({"accepted": len(accepted), "fingerprints": accepted})
                return

            if path == "/api/baseline/accept":
                fid = str(body.get("finding_id", ""))
                if not fid:
                    self._json({"error": "finding_id required"}, 400)
                    return
                fp = self.storage.accept_finding(fid, reason=body.get("reason"))
                if fp is None:
                    self._json({"error": "finding not found"}, 404)
                    return
                self._json({"accepted": 1, "fingerprint": fp})
                return

            if path == "/api/baseline/remove":
                fp = str(body.get("fingerprint", ""))
                if not fp:
                    self._json({"error": "fingerprint required"}, 400)
                    return
                removed = self.storage.remove_baseline(fp)
                self._json({"removed": removed})
                return

            if path == "/api/scan":
                config_name = str(body.get("config", ""))
                try:
                    job = self.scan_jobs.start(config_name)
                except FileNotFoundError:
                    self._json({"error": "config not found"}, 404)
                    return
                except ValueError:
                    self._json({"error": "invalid config name"}, 400)
                    return
                self._json(job, status=201)
                return

            self._json({"error": "not found"}, 404)
        except (sqlite3.Error, KeyError, ValueError) as exc:
            self._json({"error": type(exc).__name__}, 500)

    def do_PUT(self) -> None:  # noqa: N802
        self._json({"error": "method not allowed"}, 405)

    do_DELETE = do_PATCH = do_PUT


def make_server(
    host: str,
    port: int,
    database: Path | None,
    storage_dir: Path | None,
    allow_remote: bool,
    auth_token: str | None,
    cwd: Path | None = None,
) -> ThreadingHTTPServer:
    """Build (but do not start) the dashboard server. Raises ValueError on
    unsafe configuration."""
    if host not in _LOOPBACK_HOSTS and not allow_remote:
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}' without --allow-remote"
        )
    if allow_remote and not auth_token:
        raise ValueError("--allow-remote requires --token")

    workdir = Path(cwd) if cwd else Path.cwd()
    db_path = Path(database) if database else (
        Path(storage_dir) / "scans.sqlite3" if storage_dir else Path("./data/scans.sqlite3")
    )
    if not db_path.is_absolute():
        db_path = workdir / db_path
    storage = Storage(db_path, storage_directory=db_path.parent)
    scan_jobs = ScanJobManager(workdir, db_path.parent / "jobs")

    handler = type(
        "BoundDashboardHandler",
        (_DashboardHandler,),
        {
            "storage": storage,
            "auth_token": auth_token if allow_remote else None,
            "scan_jobs": scan_jobs,
        },
    )
    return ThreadingHTTPServer((host, port), handler)


def run_dashboard(
    host: str = "127.0.0.1",
    port: int = 8000,
    database: Path | None = None,
    storage_dir: Path | None = None,
    allow_remote: bool = False,
    auth_token: str | None = None,
) -> None:
    """Start the dashboard web server (blocks)."""
    server = make_server(host, port, database, storage_dir, allow_remote, auth_token)
    bound_host, bound_port = server.server_address[:2]
    print(f"Dashboard listening on http://{bound_host}:{bound_port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
