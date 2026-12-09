# AGENTS.md — Itadori / Security Challenger: Agent Context Map

> Load this file first when starting any task in this repo. It is the distilled
> architectural memory of the project (verified against the code, Dec 2026).
> Product name: **Itadori** (JJK theme: 46 checks = "cursed techniques",
> kill-chain hard stop = "Binding Vow", rival scanner = "Sukuna").
> Python package: `challenger` (`security-challenger-mvp`, Python ≥ 3.12).

## 1. What this is

An **authorized-only** security assessment platform: web vulnerability scanner
(46 checks across the kill chain), crawler (static + headless Chromium),
authenticated scanning (multi-identity), binary/mobile/source "weapons"
(angr/qiling/Ghidra-backed), a stdlib-HTTP dashboard with JWT auth, a React 19
frontend, and a fully offline test suite (~1,382 tests / 156 files).

## 2. Repo layout

| Path | Contents |
|---|---|
| `security_challenger_mvp/` | The main Python project: `src/challenger/`, `tests/`, `bench/`, `scripts/`, `docs/`, ~25 `config*.yaml` scan configs, `pyproject.toml`, `uv.lock`, `.venv/` |
| `frontend/` | React 19 + Vite SPA (`src/pages/{Landing,Dashboard,Scan,Report,Admin}.jsx`, `api.js` live bridge, `data.js` offline demo fallback) |
| `itadori-platform/` | Static HTML shell + `serve.py` stdlib dev server proxying `/api/*` |
| `itadori-ui/` | 6 standalone design prototypes (mock data, "design first") |
| `research/`, `compare/`, `ppt-build/`, `gitscan-demo/` | Notes, head-to-head harness, slide builder, dead stub |
| Root docs | **`AUDIT_REPORT.md` (read before touching checks!)**, `ITADORI_technical_research.md` |

## 3. The scan pipeline (end-to-end)

1. `python -m challenger scan config.yaml` → `cli.py` → `load_config()`
   (`${ENV:VAR:-default}` substitution → strict `AppConfig`, `extra="forbid"`).
2. **Gate:** `authorization.acknowledged` must be true, else `AuthorizationError` → exit 3. Zero requests otherwise.
3. Crawl (if enabled): discovered URLs/forms/JS endpoints → targets; OpenAPI docs ingested **before** checks; auth sessions via `perform_login` → `OriginSessionRegistry`; secrets registered for later scrubbing; `SessionAwareTransport` wraps the pinned transport.
4. Per-target (`runner._scan_one_target`): initial GET → `PolicyError` ⇒ `PolicyBlock` (not a finding); checks run sorted by kill-chain phase, gated by `kill_chain.max_phase`; `_ORIGIN_SCOPED_CHECKS` (16) run once per origin via atomic claim.
5. Threading: serial by default; `ThreadPoolExecutor` (≤64) when `max_concurrent_targets>1`; merged in submission order so parallel == serial; observation-ID collisions remapped `~N`.
6. Post-pool: JS bundle passive scans, serial timing re-verification (cap 8/check-rule), fingerprint dedupe, `_scrub_report_secrets` (9 surfaces) **before** persistence.
7. `ScanReport` → writers (json/html/sarif/pdf/md/txt, path-traversal-guarded) → `Storage.save_report` (SQLite, schema v6) → `compute_exit_code` (precedence 3>2>4>5>1>0).

**Transport SSRF defenses** (`net/policy.py`, `net/transport.py`): HTTPS-only;
exact normalized host in `scope.allowed_hosts`; DNS resolved once, **every**
answer validated (metadata IPs `169.254.169.254`/`fd00:ec2::254` always banned,
even in lab); connect to pinned IP with SNI; manual redirects (≤5, no
HTTPS→HTTP downgrade, no cross-port, Cookie/Authorization stripped);
hand-written HTTP/1.1 parser with byte caps and total deadlines.

**Findings model** (`models.py`): `Observation` = raw evidence, never has
status. `Finding` status machine: `candidate→confirmed` allowed;
`rejected/inconclusive/error` can **never** transition to `confirmed`;
severity only when confirmed (validator-enforced). `PolicyBlock` = scope
refusal record, deliberately not a vuln.

## 4. Core invariants — NEVER violate

- **Never weaken** scope guards, authorization checks, Binding Vow rules, or secret redaction (CONTRIBUTING rule 3).
- **Never silently degrade**: warnings surface via `config_summary.warnings` (crawler, auth-login-failed, `RateCeilingDegraded`) — same channel as `check_coverage`.
- A failing `progress_cb` must never break a scan (every `_emit` guarded); progress = single-line `[PROGRESS] {json}` (dashboard parses these).
- `SystemResolver` is the **only** module allowed to call `socket.getaddrinfo`; raw-socket checks receive pre-validated pinned IPs.
- All active injection checks default **disabled** + `authorization.acknowledged` + `allow_state_changing_probes` gate for state-changing probes.
- Kill chain hard stop: `installation`, `command_and_control`, `actions_on_objectives` permanently out of scope.
- Honesty: `MANDATORY_LIMITATIONS` on every report; `BENCHMARK_LABEL` ("own-fixture only"); rejected ≠ safe; candidates stay candidates.
- Cookie values never stored; `AuditEvent` strict 8-field allowlist; session tokens RAM-only.

## 5. Adding a new check (touches ~6 places — tests catch omissions)

1. New module in `checks/` implementing `Check` protocol (`name`, `required`, `run(ctx) -> CheckResult`).
2. Register in `checks/registry.py` `_REGISTRY` (name → module, class, config-attr).
3. Add to `killchain.CHECK_PHASES` (unknown plugin checks default to `delivery`).
4. Wire into `runner._scan_one_target` candidate list **and** the error-finding `_err_pairs` chain (duplicated wiring — both!).
5. Add `ChecksConfig` section (+ `coerce_*` bool validator) in `config.py`.
6. Optionally `taxonomy.RULE_DEFINITIONS` (rule_id → CWE/OWASP).
- Active injection checks: use `EndpointSpec` + `send_probe()` (`checks/injection_common.py`, `probe_helpers.py`); share `ParamProbeCheckConfig`.
- Plugins: drop `<name>.py` or `<name>/manifest.json` in `./plugins`, list in `checks.plugins.enabled_plugins`.

## 6. Dashboard & frontend

- `dashboard.py`: stdlib `ThreadingHTTPServer`, `make_server()` refuses non-loopback without `--allow-remote`+token. Auth: `auth_store.py` (PBKDF2 200k, HS256 JWT, 12h cookie `challenger_session`, JTI revocation). Mutations require header `X-Challenger-Client: challenger-dashboard` (CSRF defense).
- Key endpoints: `POST /api/scan` (config filename), `POST /api/scan-custom` (ui_forge builds YAML), `POST /api/upload` (≤100MB, zip-bomb guard), `POST /api/{side-weapon}` (13 weapons), `GET /api/scans`, `/api/scan/{job}`, `/api/run/{id}`, admin routes.
- `ScanJobManager`: spawns `python -m challenger scan <cfg> --progress` subprocesses; **active-target conflict guard** → HTTP 409 `ActiveTargetConflictError` (names conflicting job id + host + ETA; no auto-queue).
- Frontend dev: Vite on **5174**, proxies `/api` → `CHALLENGER_BACKEND` (default `http://127.0.0.1:8000`); token in sessionStorage; falls back to bundled demo data offline.
- Dashboard serves embedded SPA or built React `dist/` via `--ui-dir`/`CHALLENGER_UI_DIR`.

## 7. Rate limiting (recent work — Dec 2026)

- Per-process `TokenBucketRateLimiter` (reservation accounting) + optional **cross-process SQLite ceiling** (`data/rate_limits.sqlite3`, `BEGIN IMMEDIATE`, keyed `scheme:registrable_domain:port` so related subdomains share one ceiling). Config: `limits.global_requests_per_second` (default 16.0).
- SQLite failures **fail open but visibly**: `shared_degraded`/`shared_failure_count`/`shared_last_error` + rate-limited WARNING log + 5s retry backoff; surfaced as `config_summary.rate_ceiling` + warning entry.
- **Intentionally disabled in lab mode with default storage path** (`shared_disabled_reason="lab_mode_default_storage"`); compared as `Path` — `str(Path("./data/..."))` never equals `"./data/..."` literally (Windows/POSIX trap, fixed in `dc9719c`).
- Key commits: `eb5bc48` (conflict guard + ceiling + UI), `dc9719c` (fail-open visibility + lab-mode fix).

## 8. Weapons / binary analysis (the "weapons-merge")

- `revscan.py` (floss strings + crypto constants + angr decompile), `deepscan.py` (angr CFG reachability), `emuscan.py` (qiling sandboxed emulation — **all real sockets replaced with fakes**), `reposcan/sourcescan/mobilescan/apkscan/ipascan/desktopscan/binaryscan/runtimescan(frida)/mission.py`.
- `recovery/` backends: asar, pyinstaller (clean-room CArchive), jadx, dotnet (ilspycmd), native (Ghidra headless + angr) — with export gates + coverage honesty.
- ⚠️ **Known pre-existing issue:** `unicorn.mem_map` access violations (qiling→unicorn, Windows) fire inside **isolated child processes** — stderr noise only, tests pass, main process unaffected. Do not "fix" by upgrading blindly; contained by design.

## 9. Testing & gates

```powershell
cd security_challenger_mvp
.\.venv\Scripts\python.exe -m pytest -q            # full suite (~1,382 tests, ~13-20 min)
.\.venv\Scripts\python.exe -m pytest tests/test_<area>.py -v
python scripts/phase_gate.py                        # standing gate: live 4-target Docker benchmark
```

- **Fully offline philosophy**: `tests/fixtures/tls_server.py` (in-memory CA), `FakeResolver`, `MagicMock(spec=PinnedTransport)`, injectable fetchers (CT/cloud stay offline). New tests MUST use local fixtures only.
- Standing gate (CONTRIBUTING): full suite + `phase_gate.py` with **zero unstated drops** vs `bench/benchmark_baseline.json`.
- Known flake: `test_crawler_regression_headless_merges_static_and_csr_pages` — Playwright `Page.goto` 5s timeout under load (pre-existing, passes in isolation; unrelated to scanner logic).
- Suite quirk: unicorn/qiling child-process crash dumps appear mid-run (~36%); benign (see §8).

## 10. Quirks & gotchas

- `runner.py` check-wiring is **duplicated** (candidates + `_err_pairs`); adding a check means touching both.
- `config.py` ~line 1063: dead duplicated `return AppConfig.model_validate(raw)`.
- Observation/Finding IDs must be unique per run (SQLite PK) — runner remaps with `~N`.
- Headless crawler bypasses `PinnedTransport` (real Chromium does own TLS/DNS) — scope enforced via route interceptor; renderer cert validation intentionally off.
- Frontend "32 vs 46 checks" counting quirk: fallback counts only checks that emitted findings (see `AUDIT_REPORT.md`).
- `AUDIT_REPORT.md` documents known FP sources: `request_smuggling` (single-probe confirmation), `http_methods` (trusts `Allow`), `dns_email_security` (PSL blindness), SPA crawler blindness — read before modifying those checks.
- `.gitignore`: `data/` (large local artifacts), `*.pem/*.key`, `dist/`, `.venv/`, `gitscan-demo/`.
- The two `config.ui.*.yaml` files at `security_challenger_mvp/` root are **local configs, intentionally uncommitted**.

## 11. Dev quickstart

```powershell
cd security_challenger_mvp
# backend dashboard (port 8010):
.\.venv\Scripts\python.exe -u -m challenger dashboard --port 8010
# frontend dev server (port 5174):
cd ..\frontend; $env:CHALLENGER_BACKEND = "http://127.0.0.1:8010"; npm run dev
# CLI scan:
.\.venv\Scripts\python.exe -m challenger scan config.yaml --progress
```

Branches: `main` (active), `audit-fixes`, `weapons-merge`. Remote: `github.com/N7044/Itadori`.
Commit style: conventional commits with phase tags (see `git log`).
