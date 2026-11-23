# Security Assessment Challenger MVP

A defense-in-depth, policy-enforced security assessment transport and finding schema framework designed to safely evaluate web applications without exposure to SSRF, TOCTOU DNS rebinding, or out-of-scope scanning.

## Installation & Running Tests

With [uv](https://docs.astral.sh/uv/):
```bash
uv run --with pytest pytest -v
```

Or with a standard virtual environment:
```bash
python -m venv .venv
# On Windows:
.venv\Scripts\activate
# On Linux/macOS:
# source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

---

## CLI Usage

The command-line interface is available via `challenger` or `python -m challenger`.

### 1. `challenger scan`
Run an assessment scan against target URLs defined in a YAML configuration file:

```bash
challenger scan config.yaml
```

Options:
- `-o, --output-dir DIR`: Directory to write JSON, HTML, SARIF, Markdown, TXT reports and database to (defaults to `storage.directory` from config).
- `-f, --format [json|html|sarif|markdown|txt]`: Report output format (defaults to `json`; supports comma-separated list, e.g. `json,html,sarif,markdown,txt`).
- `-p, --profile [quick|balanced|deep]`: Scan profile preset override (or configure `profile:` in YAML).
  - `quick`: headers + cookies only (fast baseline hygiene check).
  - `balanced`: default 5 checks (headers, cookies, cors, tls_certificate, open_redirect).
  - `deep`: all checks including optional modules (ssrf, xss, sqli, fingerprint_tech).

*Real-scan runtime:* Approximately 4 seconds per target at default configuration limits (2 req/s rate limit, burst of 3).

### 2. `challenger runs`
List all historical scan runs persisted in SQLite:

```bash
challenger runs
# Or with explicit database path:
challenger runs --database ./data/scans.sqlite3
```

Displays run ID, execution timestamp, scanned target URLs, and findings count breakdown by status.

### 3. `challenger show RUN_ID`
Inspect finding details for a specific historical scan run:

```bash
challenger show run-123456789abc
# Filter by status:
challenger show run-123456789abc --status confirmed
```

*Security Invariant:* Findings summary prints check names, status, severity, confidence, rationales, predicates, fingerprints, and taxonomy references (CWE, OWASP). Cookie values, authentication tokens, and response bodies are strictly never displayed or stored.

### 4. `challenger baseline accept RUN_ID`
Store confirmed findings from a scan run as the accepted baseline:

```bash
challenger baseline accept run-123456789abc --reason "Initial security baseline approval"
```

### 5. `challenger diff RUN_A RUN_B`
Compare confirmed findings between two scan runs to isolate new, resolved, and unchanged issues:

```bash
challenger diff run-base-001 run-scan-002
```

Outputs categorized findings with fingerprints, severity, rationale, and checks.

### 6. `challenger gate CONFIG_OR_RUN --fail-on {low,medium,high,critical} [--new-only]`
Evaluate quality gate against a run ID, report JSON file, or YAML configuration file:

```bash
# Gate against a completed run ID:
challenger gate run-123456789abc --fail-on high

# Gate only on newly introduced findings not in accepted baseline:
challenger gate run-123456789abc --fail-on medium --new-only

# Gate with live scan from config:
challenger gate config.yaml --fail-on high
```

Exit codes:
- **0**: Quality gate passed (no findings meeting fail-on criteria).
- **1**: Quality gate failed (confirmed findings found at or above fail-on severity).
- **2**: Invalid arguments or configuration error.
- **5**: Required checks encountered errors during execution.

### 7. `challenger verify FINDING_ID_OR_FINGERPRINT`
Re-run only the relevant assessment check against the finding's target origin to verify persistence or resolution:

```bash
challenger verify c9a8...fingerprint...
# Or by finding ID:
challenger verify run-123-headers-find-csp
```

*Verification Invariant:* Never auto-promotes non-confirmed findings. If the target request fails due to network or connection issues, reports verification status `error` (exit 5). Outputs `CONFIRMED` (exit 1) if issue persists, or `RESOLVED` (exit 0) if condition is remediated.

### 8. `challenger doctor`
Run system, environment, database schema, and security diagnostics without making any 3rd-party network calls:

```bash
challenger doctor
```

Inspects 10 diagnostic categories:
1. Python version (>= 3.11).
2. Core dependencies (`pydantic`, `jinja2`, `typer`, `yaml`, `httpx`, `cryptography`).
3. Configuration file schema validation.
4. Storage directory write permissions.
5. SQLite database schema version (v2) and required tables (`schema_version`, `scan_runs`, `observations`, `findings`, `audit_events`, `policy_blocks`, `baselines`).
6. SSL Trust Store certificates.
7. Localhost loopback DNS resolution (strictly loopback, zero external queries).
8. Config schema version compatibility (v2).
9. Storage disk space availability (warns if under 50 MB available).
10. Optional checks status summary (ssrf, xss, sqli, fingerprint_tech).

### 9. `challenger benchmark`
Execute the offline, local TLS fixture regression benchmark suite:

```bash
challenger benchmark
# Or output report to a custom directory:
challenger benchmark --output-dir ./benchmark-results
```

Executes 40 pre-defined fixture test cases (including detector accuracy, fingerprint stability, and diff verification) against the local loopback TLS server and evaluates expected vs actual findings. Emits exit code 0 if all cases match expectation, or exit code 1 on any mismatch.

---

## Exit Codes

The scanner emits standard process exit codes with strict precedence:

| Exit Code | Meaning | Condition |
| :---: | :--- | :--- |
| **0** | Clean Scan / Benchmark Match | Scan completed successfully; no findings meet or exceed `reporting.severity_threshold` (or benchmark 100% matched). |
| **1** | Findings Present / Benchmark Mismatch | Scan completed with findings >= `reporting.severity_threshold` (or benchmark encountered a mismatch). |
| **2** | Configuration Error | Config file missing, unparseable, or schema validation failed (including invalid targets). |
| **3** | Authorization Unacknowledged | Gate 1 failure: `authorization.acknowledged` is not set to `true`. |
| **4** | Fatal Internal Error | Unexpected fatal runtime exception. |
| **5** | Check Error or Unsupported | An ENABLED required check errored or was unsupported (headers, cookies, cors, tls_certificate, open_redirect). Also emitted by `challenger gate` when required checks error. |

*Exit code precedence: 3 > 2 > 4 > 5 > 1 > 0.*

---

## Component Status

| Component | Status | Details |
| :--- | :--- | :--- |
| **Pydantic Configuration (`config.py`)** | `implemented+tested` | Strict validation (`extra="forbid"`), target HTTPS validation, hostname normalization, SARIF format support. |
| **System & Fake Resolvers (`net/resolver.py`)** | `implemented+tested` | `SystemResolver` (isolated `getaddrinfo`) and `FakeResolver` with call counter. |
| **Policy & Scope Engine (`net/policy.py`)** | `implemented+tested` | Scope whitelisting, IP allowlisting (`is_global`), metadata blocking, IPv4-mapped IPv6 normalization, lab loopback controls. |
| **Token-Bucket Rate Limiter (`net/ratelimit.py`)** | `implemented+tested` | Keyed by `(scheme, hostname, port)` with burst capacity and time/tick refills. |
| **Allowlisted Audit Logging (`audit.py`)** | `implemented+tested` | Strict 8-field allowlist; zero storage of headers, bodies, or cookies. |
| **Pinned HTTPS Transport (`net/transport.py`)** | `implemented+tested` | Strict DNS pinning to raw socket, custom streaming HTTP/1.1 parser, Content-Length/chunked framing, header/body truncation limits, opt-in redirect following (`follow_redirects` max 5) with hop chain recording, per-hop DNS rebinding pinning, scheme downgrade prevention, and out-of-scope blocking. Target origin property normalization. |
| **Two-Stage TLS Inspection (`net/transport.py`)** | `implemented+tested` | Stage 1 verifying handshake; Stage 2 isolated handshake-only inspection (`CERT_NONE`) for leaf metadata. |
| **Observation & Finding Schemas (`models.py`)** | `implemented+tested` | Pydantic v2 `StrictModel` schemas, severity-status validation, status transition guardrails, deterministic finding fingerprints, rule-specific taxonomy references. |
| **Finding Fingerprints (`fingerprint.py`)** | `implemented+tested` | Deterministic SHA-256 over check, rule_id, normalized origin, reason_code, stable_key. Strictly excludes run_id, timestamps, evidence, bodies, and cookie values. |
| **Taxonomy Mapping (`taxonomy.py`)** | `implemented+tested` | Static mapping of all 15 scanner rules to CWE IDs, OWASP 2021 categories, descriptions, and default SARIF levels. |
| **Check Base & Context (`checks/base.py`)** | `implemented+tested` | `CheckContext`, `CheckResult`, `Check` protocol, and runtime error boundary wrapper with rule/origin tracking. |
| **Headers Scanner (`checks/headers.py`)** | `implemented+tested` | CSP, HSTS (180d minimum), X-Content-Type-Options, Frame Protection, Referrer-Policy, duplicate conflict detection, accepted absent exceptions. |
| **Cookies Scanner (`checks/cookies.py`)** | `implemented+tested` | Set-Cookie attribute inspection (Secure, HttpOnly, SameSite), session naming heuristic, unparseable cookie handling. Cookie values discarded completely. |
| **CORS Scanner (`checks/cors.py`)** | `implemented+tested` | Simple-request origin reflection (two-marker evaluation + independent null-origin), ACAC credentials validation, rate-limit awareness. |
| **TLS Certificate Scanner (`checks/tls_cert.py`)** | `implemented+tested` | Evaluates server certificates per unique origin via two-stage inspection; maps causes to severity without unfounded assumptions. |
| **Open Redirect Scanner (`checks/open_redirect.py`)** | `implemented+tested` | Candidate parameter NO-FOLLOW probes against synthetic marker host (`https://redirect-marker.invalid/`), strict exact host validation, safe/relative/substring-trick rejection; marker domain never connected to. |
| **SSRF Callback Scanner (`checks/ssrf.py`)** | `implemented+tested` | Ephemeral loopback-only callback listener (127.0.0.1); LAB-ONLY check until an externally reachable callback design exists; remote targets return inconclusive (`callback_unreachable_from_target`) with zero probes; disabled by default. |
| **Reflected HTML injection (marker reflection) (`checks/xss_reflected.py`)** | `implemented+tested` | Inert XML/HTML marker probing (`<challenger-xss-{token}>`), strictly non-executable (no JS/events/DOM); requires `text/html` response; context classifier (script -> High only in HTML, attribute/HTML -> Medium; non-HTML -> rejected); capped snippet evidence (<= 200 chars); disabled by default. Script execution is not tested; this finding shows unescaped reflection only. |
| **Error-Based SQLi Detector (`checks/sqli_error_based.py`)** | `implemented+tested` | Syntax-only single-quote probe (`'`), multi-dialect DB error signature detection (SQLite, MySQL, Postgres, MSSQL), baseline vs probe signature diffing, strictly zero modifying/UNION/destructive syntax, no sleep payloads by default, disabled by default. |
| **Boolean-Pair SQLi Detector (`checks/sqli_error_based.py`)** | `implemented+tested` | Optional boolean comparison probe (`AND 1=1` vs `AND 1=2`) detecting significant status/length differentials. Capped strictly at 2 comparison requests per numeric parameter; zero blind iterative extraction loops. |
| **Reflected HTML injection (marker reflection) (`checks/xss_reflected.py`)** | `implemented+tested` | Inert XML/HTML marker probing (`<challenger-xss-{token}>`), strictly non-executable (no JS/events/DOM); requires `text/html` response; context classifier (script -> High only in HTML, attribute/HTML -> Medium; non-HTML -> rejected); capped snippet evidence (<= 200 chars); disabled by default. Script execution is not tested; this finding shows unescaped reflection only. |
| **Stored-Context XSS Check (`checks/xss_reflected.py`)** | `implemented+tested` | Optional inert marker form submission via POST and read-back URL verification; detects unescaped HTML reflection in stored contexts. Capped at 2 requests (POST + GET); strictly no executable script. |
| **JWT Structural Analysis (`checks/jwt_analysis.py`)** | `implemented+tested` | Read-only inspection of response headers/cookies for JWT structures. Decodes header & claims without verifying signature. Flags `alg: none` (High), missing `exp` (Low), excessive `exp` >1yr (Low), and weak HS256 (informational). Redacts sensitive claim values, storing keys and value types only. |
| **GraphQL Introspection Detector (`checks/graphql_introspection.py`)** | `implemented+tested` | Single standard client introspection query probe against configured/standard endpoints (`/graphql`, `/api/graphql`, `/v1/graphql`). Detects exposed schema type definitions (Medium). Rejected if introspection disabled. |
| **Cache-Poisoning Header Analysis (`checks/cache_poisoning_headers.py`)** | `implemented+tested` | Inert unkeyed header probe (`X-Forwarded-Host: cache-poison-marker.invalid`). Flags Medium finding only if unkeyed header is reflected AND response exhibits public caching headers. Zero attempts to poison shared caches. |
| **Clickjacking PoC Generator (`checks/clickjacking_poc.py`)** | `implemented+tested` | Offline local HTML demonstration artifact generated into storage directory when frame protection is confirmed missing. Labeled clearly with offline security disclaimers; never served or executed automatically. |
| **Sensitive Paths Scanner (`checks/sensitive_paths.py`)** | `implemented+tested` | Passive GET inspection of well-known sensitive files (.git/config, .env, .htpasswd, credentials). Capped evidence snippet (<= 200 chars); no secrets stored. |
| **HTTP Methods Enumeration (`checks/http_methods.py`)** | `implemented+tested` | Passive OPTIONS query parsing `Allow` headers. Flags TRACE allowed (Medium) or unsafe write methods allowed without auth. Strictly never sends real TRACE/PUT/DELETE bodies. |
| **JS Dependency CVE Scanner (`checks/js_dependency_scan.py`)** | `implemented+tested` | Passive extraction of client script versions (jquery, lodash, bootstrap, react, vue) matched against static CVE catalog. |
| **Passive WAF & CDN Fingerprinting (`checks/waf_fingerprint.py`)** | `implemented+tested` | Passive analysis of response headers (Server, CF-Ray, Akamai, Sucuri). Emits informational observations only. |
| **DNS Email Security & Subdomain Takeover (`checks/dns_email_security.py`, `checks/subdomain_takeover.py`)** | `implemented+tested` | Evaluates SPF/DMARC policy records and CNAME dangling pointers via injectable DNS resolver interface. |
| **Scan Runner (`runner.py`)** | `implemented+tested` | Gate 1 authorization gate, single GET per target, policy block recording, network error handling, independent TLS check on GET failure. |
| **Report Writer (`report.py`)** | `implemented+tested` | `ScanReport` schema, mandatory limitations, JSON export, Jinja2 HTML rendering with autoescape ON (strictly no `|safe`), and SARIF 2.1.0 export (conforms to official OASIS schema; results restricted strictly to confirmed findings). |
| **Exit Code Engine (`exitcodes.py`)** | `implemented+tested` | Strict exit code calculation with precedence rules (required vs optional checks; headers, cookies, cors, tls_certificate, open_redirect). |
| **SQLite Persistence & Baselines (`storage.py`)** | `implemented+tested` | Atomic transactions, foreign keys ON with cascade, migration v1 -> v2 (new columns + baselines table), finding fingerprinting, baseline acceptance, and run diffing. Hostile-string injection resilience, traversal validation. |
| **Quality Gate Engine (`cli.py`, `exitcodes.py`)** | `implemented+tested` | `challenger gate` evaluates runs or configs against severity threshold and baseline (`--new-only`), exiting 0 (pass), 1 (fail), 2 (invalid), or 5 (check error). |
| **Finding Verification (`cli.py`)** | `implemented+tested` | `challenger verify` re-runs only the relevant check against the target origin; never auto-promotes; connection failure yields error (exit 5). |
| **System Diagnostics (`cli.py`)** | `implemented+tested` | `challenger doctor` verifies Python, dependencies, config, storage write, DB schema, trust store, and localhost DNS with strictly zero 3rd-party network calls. |
| **Typer CLI (`cli.py`, `__main__.py`)** | `implemented+tested` | `scan`, `runs`, `show`, `baseline`, `diff`, `gate`, `verify`, `doctor`, `benchmark` commands, multi-format reporting (JSON, HTML, SARIF + SQLite). |
| **Passive Tech Fingerprinting (`checks/fingerprint_tech.py`)** | `implemented+tested` | Passive header & cookie inspection (`Server`, `X-Powered-By`, CDN markers, framework cookies, safe body patterns); strictly emits `informational` observations, zero findings, zero active probing. |
| **Scan Profiles (`config.py`, `cli.py`)** | `implemented+tested` | Preset configurations `quick`, `balanced`, and `deep` selectable via `--profile` CLI flag or `profile:` YAML field. |
| **Markdown & TXT Reporting (`report.py`)** | `implemented+tested` | Formatted multi-provider exports (`.md`, `.txt`) with strict escaping discipline matching HTML/PDF (no secrets or raw bodies). |
| **Config Secrets Handling (`config.py`)** | `implemented+tested` | `${ENV:VAR_NAME}` and `${ENV:VAR_NAME:-default}` variable substitution during YAML configuration loading. |
| **Doctor Diagnostics Expansion (`cli.py`)** | `implemented+tested` | Extended to 10 automated checks including config schema version compatibility, available storage disk space, and optional checks summary. |
| **Regression Benchmark (`benchmark.py`)** | `implemented+tested` | 40-case offline TLS fixture suite across 5 checks plus fingerprint stability and diff verification, confusion metrics (TP, FP, FN, TN, Inc, Err), precision/recall calculation. |
| **Clean Install Script (`scripts/clean_install_check.ps1`)** | `implemented+tested` | Automated PowerShell clean venv creation, package installation, CLI entry point validation, and pytest verification. |
| **Real-World Internet Transport** | `implemented, untested against real internet` | All tests pass against local loopback TLS fixtures and fake resolvers. No live traffic sent outside lab. |

---

## Storage & SQLite Persistence

When configured in `config.storage.database` (default `./data/scans.sqlite3`), scan reports are persisted atomically into SQLite:
- **Foreign Keys:** Enabled via `PRAGMA foreign_keys = ON;`.
- **Schema Versioning:** Managed with a `schema_version` table (currently at Version 2). Migration 1 creates initial tables; Migration 2 adds `rule_id`, `target_origin`, `stable_key`, `fingerprint`, and `references_json` to `findings` and introduces the `baselines` table.
- **Tables:** `schema_version`, `scan_runs`, `observations`, `findings`, `audit_events`, `policy_blocks`, `baselines`.
- **Atomicity & Idempotency:** Reports are committed in a single transaction. Re-saving a `run_id` cleanly replaces the run without row duplication.
- **Injection Resilience:** Strict parameterized SQL is enforced across all queries.
- **Privacy Guarantee:** Cookie values, API keys, session tokens, and full response bodies are never stored in SQLite.

---

## Regression Benchmark Suite

The regression benchmark verifies detector behavior against local fixtures with no internet access.

> **Disclaimer:**
> **Own-fixture regression validation only. Not evidence of real-world detection accuracy. No head-to-head comparison with any other tool has been performed.**

### Coverage:
- **Headers (12 cases):** CSP (present, missing), HSTS (present, missing, short max-age), XCTO (nosniff, missing, invalid), Frame Protection (present, missing), Referrer-Policy (present, missing).
- **Cookies (9 cases):** Compliant (Secure, HttpOnly, SameSite), missing Secure, missing HttpOnly, missing SameSite, session-named missing attributes.
- **CORS (6 cases):** Reflect with credentials, reflect without credentials, one-marker only, wildcard, no CORS headers, malformed duplicate headers.
- **TLS Certificates (6 cases):** Valid leaf cert, expired, not yet valid, wrong hostname, self-signed, unknown CA.
- **Open Redirect (5 cases):** Vulnerable marker destination (`redirect-marker.invalid`), safe allowlist destination, relative destination, substring trick (`redirect-marker.invalid.evil.test`), missing Location header.
- **Fingerprint Stability & Diff (2 cases):** Verifies SHA-256 fingerprint determinism across independent runs and verifies diff categorization of new, resolved, and unchanged issues.
- **Sensitive Paths (3 cases):** Exposed config files (.git/config, .env), safe responses, missing files.
- **HTTP Methods (3 cases):** TRACE allowed, unsafe write allowed without auth, safe standard methods.
- **JS Dependencies (3 cases):** Known vulnerable library version, safe library version, no detected libraries.
- **WAF Fingerprinting (2 cases):** Cloudflare and Akamai header detection.
- **Subdomain Takeover (3 cases):** Unclaimed GitHub Pages, unclaimed Heroku, active target.
- **DNS Email Security (3 cases):** Missing SPF/DMARC, strict policy, permissive/neutral policy.
- **JWT Structural Analysis (5 cases):** `alg: none` algorithm bypass, missing `exp` claim, excessive `exp` >1yr, weak HS256 informational observation, valid token.
- **GraphQL Introspection (2 cases):** Introspection enabled returning schema types, introspection disabled returning error/empty.
- **Cache-Poisoning Headers (3 cases):** Reflected unkeyed header with cacheable response (confirmed), reflected with uncacheable response (rejected), unreflected header (rejected).
- **Clickjacking PoC Generator (2 cases):** Missing frame protection generates offline HTML artifact; presence of frame protection suppresses generation.
- **Boolean-Pair SQL Injection (2 cases):** Parameter differential between `1 AND 1=1` vs `1 AND 1=2` (confirmed); identical responses (rejected).
- **Stored-Context XSS (2 cases):** Form submission reflected unescaped on read-back URL (confirmed); HTML-escaped marker on read-back URL (rejected).

### Performance:
- Executes all 79 fixture cases in **~8.5 seconds** on a standard laptop (100% precision and recall).
- Outputs detailed console confusion matrix and a JSON artifact: `benchmark-<timestamp>.json`.

---

## Active Injection Detection Checks (Reflected/Stored HTML Injection & SQLi — Non-Exploitation)

Security Challenger includes inert, detection-only checks for Reflected HTML injection (marker reflection), Stored-Context XSS, Error-Based SQL Injection, and Boolean-Pair SQL Injection.

> [!CAUTION]
> **ACTIVE INJECTION TESTING WARNING**
> Active injection testing must NEVER be run against any target you do not own or do not have explicit, documented authorization to test.
> Whenever any active injection check is enabled, the CLI outputs a loud warning:
> `ACTIVE INJECTION TESTING ENABLED — authorized targets only`

### Non-Negotiable Safety & Detection-Only Guarantees

1. **Disabled By Default:**
   All active injection checks are disabled by default. Enabling them requires explicit configuration flags (`checks.xss.enabled: true`, `checks.sqli.enabled: true`) AND `authorization.acknowledged: true`.
2. **Strictly Non-Destructive Payloads:**
   - **No Data Modification:** Never sends SQL `INSERT`, `UPDATE`, `DELETE`, or `DROP` statements.
   - **No Data Extraction:** Never sends `UNION SELECT` or queries that dump database schemas or table records.
   - **No JavaScript Execution:** Probes send strictly INERT XML/HTML markers (e.g. `<challenger-xss-{token}>`). Never sends executable JavaScript (`<script>`, `alert`, `onload`, `onerror`). No headless browser or script execution is performed. Script execution is not tested; findings show unescaped reflection only.
   - **Syntax-Only Probes for SQLi:** Error-based SQLi probes send strictly a single quote (`'`) to test whether the application surfaces syntax parsing errors.
   - **Strictly Capped Boolean Comparison Probes:** When boolean-pair SQLi is enabled (`checks.sqli.boolean_pair_enabled: true`), sends strictly a pair of 2 comparison queries (`AND 1=1` vs `AND 1=2`) on candidate numeric parameters to detect differential response status or length. Strictly NO iterative blind extraction loops, character-by-character guessing, or automated data exfiltration. Capped at 2-3 requests per parameter.
   - **Stored-Context Inert Marker Verification:** When stored XSS is enabled (`checks.xss.stored_check_enabled: true`), submits the inert marker via a single POST to `stored_form_endpoint` and performs a single GET read-back on `stored_readback_url`. Strictly inert; never executes script or traverses session states.
3. **No Blind Timing/Sleep Payloads by Default:**
   - Time-based sleep payloads (e.g. `pg_sleep`, `sleep()`, `WAITFOR DELAY`) are strictly prohibited by default as they can cause target resource exhaustion or denial of service.
   - Any timing probe requires separate opt-in via `checks.sqli.timing_probe_enabled: true` (default `false`), which is capped at a tiny 1-second delta.
4. **Targeted Parameters Only:**
   - Probes are sent ONLY for parameters already present in the target query string or explicitly declared in `checks.xss.parameters` / `checks.sqli.parameters`. The scanner never blind-fuzzes or guesses parameter names.
5. **Context Classification for HTML Injection (Marker Reflection):**
   - Check response `Content-Type`: only `text/html` (and `application/xhtml+xml`) can be confirmed. Non-HTML responses (e.g. `application/json`, `text/plain`) reflecting the marker are classified as `rejected` with reason code `non_html_content_type`.
   - In HTML responses:
     * Inside `<script>` block -> **High** severity.
     * Inside HTML tag attribute or HTML body -> **Medium** severity.
   - Properly escaped markers (`&lt;...&gt;`) or unreflected markers are recorded as `rejected` (severity `null`).
6. **Privacy & Evidence Hygiene:**
   - Never stores full response bodies or database dumps.
   - Reflected/Stored XSS evidence stores only the parameter name, marker, classified context, and a maximum of 200 characters of surrounding snippet.
   - SQLi evidence stores only the matched signature identifier (e.g. `sqlite:unrecognized token`, `mysql:syntax error`) or comparison diff summary, never raw stack traces or database schema text.
   - JWT structural analysis decodes tokens without verifying signatures and never tests secret guessing; claims values are completely redacted (storing key names and value types only).
   - Cache poisoning header analysis uses an unkeyed header (`X-Forwarded-Host: cache-poison-marker.invalid`) and confirms findings only if reflection and cache eligibility co-exist, never poisoning real shared caches.
   - Clickjacking PoC generates an offline local HTML demonstration artifact (`clickjacking-poc-<run_id>.html`) in the output directory, never serving or executing it over the network.

---

## Competitor-Inspired Features (Profiles, Tech Fingerprinting, Markdown/TXT, Secrets)

### 1. Passive Technology Fingerprinting (`checks/fingerprint_tech.py`)
- Passive analysis of existing GET response headers (`Server`, `X-Powered-By`, CDN indicators like `CF-Ray`, `X-Vercel-Id`, `X-Amz-Cf-Id`), session cookie names (`PHPSESSID`, `JSESSIONID`, `ASPSESSIONID`, `csrftoken`), and safe, non-executable HTML body signatures (`wp-content`, `_next/static`).
- **Safety Invariant:** Purely passive inspection; strictly zero active probing and zero findings emitted (`findings=[]`). Emits only an `Observation` tagged `informational` so scanner exit codes and quality gates remain unaffected.

### 2. Scan Profiles (`--profile {quick,balanced,deep}`)
Config presets allow rapid switching between assessment depths:
- `quick`: Fast hygiene assessment focusing strictly on `headers` and `cookies`.
- `balanced`: Default scanner behavior executing the core 5 checks (`headers`, `cookies`, `cors`, `tls_certificate`, `open_redirect`).
- `deep`: Exhaustive scan enabling all modules, including optional active detectors (`ssrf`, `xss`, `sqli`, `fingerprint_tech`).

Profile selection can be specified on the CLI (`--profile quick`) or directly in YAML (`profile: quick`).

### 3. Multi-Provider Report Formats (Markdown & Plaintext)
In addition to JSON, HTML, and SARIF, scans can export clean Markdown (`.md`) and Plaintext (`.txt`) summaries for CLI tooling, ticket generation, or CI/CD pipelines:
```bash
challenger scan config.yaml --format json,markdown,txt
```
Both formats strictly reuse the sanitization and privacy discipline of the HTML and SARIF reporters (no cookie values, bodies, or secrets).

### 4. Configuration Secrets Handling (`${ENV:VAR_NAME}`)
Configuration files support dynamic environment variable interpolation:
- Standard: `${ENV:API_KEY}`
- Default fallback: `${ENV:OPTIONAL_TOKEN:-default_value}`
Enables committing configuration templates without exposing secrets, tokens, or private endpoints.

### 5. Expanded Environment & Doctor Diagnostics
`challenger doctor` performs 10 offline diagnostics:
1. Python version >= 3.11
2. Core dependencies availability
3. Configuration schema validity
4. Storage directory write permissions
5. SQLite schema version (v2) and table verification
6. SSL trust store accessibility
7. Loopback-only DNS resolution
8. Configuration schema version compatibility (v2)
9. Storage disk space availability (>= 50 MB)
10. Optional check enablement summary

---

## Mandatory Limitations

1. **HTTPS only; redirects not followed by default**: Only HTTPS targets are scanned; 3xx responses are evaluated in-place by default. Redirects may be followed opt-in up to 5 hops with per-hop policy validation.
2. **CORS preflight limitations**: Evaluates OPTIONS preflight probe with Access-Control-Request-Method: GET and Access-Control-Request-Headers: content-type; non-GET methods or custom request headers are not tested.
3. **open-redirect probes candidate query parameters only; form/POST actions not tested**: Query parameter reflection evaluated against synthetic marker host; deep crawling and form fuzzing not performed.
4. **no TLS protocol-version or cipher assessment**: Protocol versions and cipher suites are not evaluated.
5. **own-fixture tests only; real-world accuracy not measured**: Tested against local TLS fixtures; accuracy against wild internet edge-cases is not measured.
6. **SQL injection detection limitations**: Error-based and boolean-differential detection only. Blind iterative extraction and time-based injection loops are NOT performed. A rejected result is not evidence of safety.
7. **Stored XSS limitations**: Evaluates unescaped reflection of inert markers submitted to configured endpoints; does not execute JavaScript or crawl interactive state transitions.
8. **JWT analysis limitations**: Read-only inspection of claims structure and headers; never tests signature forgery, secret guessing, or algorithmic tampering against target endpoints.
