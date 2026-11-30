# Power Sprint 1 — Benchmark & Measurement Results (`scan`)

**Date:** 2026-11-30  
**Branch:** `audit-fixes` (`abf31f1`) vs. pre-Sprint-1 git worktree (`f40152e`, `[audit #9]`)  
**Ground Truth Reference:** [bench/exposure_ground_truth.md](../bench/exposure_ground_truth.md) (written prior to any benchmark execution or hold-out inspection)

---

## 1. Methodology & Environment

- **Pre-Fix Baseline:** Separate `git worktree` checked out at `f40152e` (`fix(crawler): check SimHash before adding pages and filter jsminer junk paths [audit #9]`), executed via `PYTHONPATH` isolation against the same Python `.venv`.
- **Current Build:** Branch `audit-fixes` at `abf31f1` (Phases 1–3 complete: `1.1`–`3.2`, `1149` passing unit/integration tests).
- **OWASP ZAP Baseline:** `ghcr.io/zaproxy/zaproxy:stable` running official Automation Framework plan (`spider` `maxDuration: 2` min + `passiveScan-wait` + `traditional-json` report).
- **Config Parity:** Identical `forged_template.yaml` (all `46` checks enabled, `crawler.headless: true`, `verification.timing_reverify_enabled: true`, `intel.enabled: true`, `8.0 req/s`, `max_rule_requests: 10`, `max_total_requests: None`), bridged through `scripts/bench_runner.py`'s local TCP-to-TLS tunnel.
- **Target Hygiene:** Every Docker container / Compose stack (`bkimminich/juice-shop:latest`, `vulnerables/web-dvwa:latest`, `erev0s/vampi:latest`, OWASP `crAPI` Compose) was torn down and freshly restarted **before each individual scan run**.

> **Operational Caveat (`intel` / CVE Candidate Promotion):** Although `intel.enabled: true` was set in the benchmark template, `bench_runner.py` overrides `os.environ["SSL_CERT_FILE"]` with the ephemeral local lab CA for the duration of `run_scan()`. As a result, outbound HTTPS calls from `Enricher` to `services.nvd.nist.gov` and CISA KEV failed TLS verification (`ConnectError`, `{'kev': 'unavailable', 'nvd': 'unavailable'}`), producing `0` `known_vulnerable_version_candidate` findings in these runs even though exact CPE+version strings were extracted (e.g., DVWA `cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*`).

---

## 2. Executive Comparison Table (Pre-Fix vs. Current vs. OWASP ZAP)

Recall denominator uses the **in-scope unauthenticated black-box exposure/issue subset** defined in `bench/exposure_ground_truth.md` before scanning.

| Target (Role) | Metric | Pre-Sprint-1 (`f40152e`) | Current (`abf31f1`) | OWASP ZAP Baseline (`stable`) |
|---|---|---|---|---|
| **Juice Shop** (Dev) | **Exposure Recall** | 3 / 16 (18.8%) | **5 / 16 (31.3%)** | 2 / 16 (12.5%) |
| | **Confirmed Findings (TP / FP)** | 8 (`8 TP / 0 FP`, 2 misattributed URLs) | **10 (`10 TP / 0 FP`, all accurately attributed)** | 3 alert types (`15` instances; passive only) |
| | **Endpoint Inventory vs. Real Routes** | `0` structured (`attack_surface.endpoints` absent) | **`9`** `headless` endpoints (~50+ real routes, ~18%) | `95` spidered URLs (incl. static assets/line artifacts) |
| | **Attack Chains / `exploitable_by_anyone`** | `0` chains / N/A | **`1` chain (`high`: Swagger UI + `/metrics`)** / `0` high+ | N/A |
| | **Requests / Duration** | `3539` reqs / `916.68 s` | `4203` reqs / `944.84 s` (`errors: 16 -> 1`) | N/A (`272.82 s`) |
| **DVWA** (Dev) | **Exposure Recall** | 1 / 12 (8.3%) *(cookies only; 302 blocked crawl)* | **1 / 12 (8.3%)** *(+ `login.php` form inventory)* | **5 / 12 (41.7%)** *(spider followed 302)* |
| | **Confirmed Findings (TP / FP)** | 6 (`6 TP / 0 FP`) | **6 (`6 TP / 0 FP`)** | 11 alert types (`31` instances) |
| | **Endpoint Inventory vs. Real Routes** | `0` | **`1`** (`POST /login.php` form vs ~5 unauth / ~18 total) | `29` spidered URLs (found `login.php`, `setup.php`, `about.php`, `instructions.php`) |
| | **Attack Chains / `exploitable_by_anyone`** | `0` / N/A | `0` / `0` | N/A |
| | **Requests / Duration** | `300` reqs / `255.76 s` | `516` reqs / `373.69 s` (`errors: 9 -> 0`) | N/A (`58.41 s`) |
| **VAmPI** (Hold-Out 1) | **Exposure Recall** | 2 / 9 (22.2%) *(openapi.json + headers)* | **5 / 9 (55.6%)** *(openapi JSON/YAML, `/console`, headers)* | 1 / 9 (11.1%) *(missed OpenAPI + `/console`)* |
| | **Confirmed Findings (TP / FP)** | 6 (`6 TP / 0 FP`, `openapi.json` attributed to `/`) | **9 (`9 TP / 0 FP`, all accurately attributed)** | 2 alert types (`4` instances) |
| | **Endpoint Inventory vs. Real Routes** | `0` | **`14 / 14` (100% of OpenAPI REST operations)** | `3` spidered URLs (`/`, `robots.txt`, `sitemap.xml`) |
| | **Attack Chains / `exploitable_by_anyone`** | `0` / N/A | **`1` (`critical`: OpenAPI + Werkzeug `/console`)** / **`1` (`critical`)** | N/A |
| | **Requests / Duration** | `380` reqs / `156.99 s` | `516` reqs / `179.68 s` | N/A (`48.32 s`) |
| **crAPI** (Hold-Out 2) | **Exposure Recall** | 2 / 11 (18.2%) *(`/.env` + headers)* | **2 / 11 (18.2%)** *(accurate `/.env` URL + SPA soft-404 safe)* | 2 / 11 (18.2%) *(headers + Server banner + Unix timestamp; missed `/.env`)* |
| | **Confirmed Findings (TP / FP)** | 7 (`7 TP / 0 FP`, `/.env` attributed to `/`) | **7 (`7 TP / 0 FP`, `/.env` accurately attributed)** | 6 alert types (`15` instances) |
| | **Endpoint Inventory vs. Real Routes** | `0` | **`0`** (~25+ real routes inside React JS bundle) | `7` unique alert URLs (spidered `main.8c78208c.js`) |
| | **Attack Chains / `exploitable_by_anyone`** | `0` / N/A | `0` / **`2` (`high`: `/.env` via `sensitive_paths` & `rule_engine`)** | N/A |
| | **Requests / Duration** | `380` reqs / `197.63 s` | `516` reqs / `212.00 s` | N/A (`82.65 s`) |

*Notes:*
- `rule_engine` executed **61 / 61** bundled rules (`150` requests, `0` load errors, `0` skipped for budget) across all 4 targets on `abf31f1`, up from **9 / 9** (`15` requests) on `f40152e`, with **zero false positives** triggered by Juice Shop or crAPI SPA catch-all `index.html` responses.
- All findings on `abf31f1` carry `auth_context: "unauthenticated"`.

---

## 3. Detailed Per-Target Confirmed Findings & TP/FP Judgment

### 3.1 OWASP Juice Shop (`:3000`) — Development Target

#### Pre-Sprint-1 (`f40152e`) — 8 Confirmed (`8 TP / 0 FP`, 2 misattributed URLs)
1. `cors/cors_preflight` (`/`): **TP** — Express permits wildcard CORS preflight (`GET`, `content-type`).
2. `headers/content_security_policy` (`/`): **TP** — CSP header is absent on Juice Shop `/`.
3. `headers/strict_transport_security` (`/`): **TP** — HSTS absent.
4. `headers/referrer_policy` (`/`): **TP** — `Referrer-Policy` absent.
5. `rule_engine/security-txt` (`/redirect?to=https://github.com/juice-shop/juice-shop`): **TP (misattributed URL)** — `security.txt` genuinely exists at `/.well-known/security.txt`, but origin-scoped `rule_engine` ran against the first crawled URL (`/redirect?...`).
6. `sensitive_paths/sensitive_path_exposed` (`/socket.io/?EIO=4&...`): **TP (misattributed URL)** — `/metrics` is truly exposed, but pre-fix `sensitive_paths` tagged the `/socket.io/` target URL.
7. `headers/x_content_type_options` (`/socket.io/...`): **TP** — `X-Content-Type-Options` missing on `/socket.io/` polling response.
8. `headers/frame_protection` (`/socket.io/...`): **TP** — Frame protection absent on `/socket.io/` polling response.

#### Current (`abf31f1`) — 10 Confirmed (`10 TP / 0 FP`, clean attribution)
1–6. Same 6 header/CORS findings (`cors_preflight`, `content_security_policy`, `strict_transport_security`, `referrer_policy`, `x_content_type_options`, `frame_protection`): **All TP**, all labeled `auth_context="unauthenticated"`.
7. `rule_engine/prometheus-metrics-exposure` (`/`): **TP (NEW in Sprint 1)** — Confirmed `/metrics` exposing Prometheus `# TYPE` / `# HELP` metrics.
8. `rule_engine/security-txt` (`/`): **TP (attribution fixed)** — Correctly attributed to origin `/` rather than `/redirect`.
9. `rule_engine/swagger-ui-exposure` (`/`): **TP (NEW in Sprint 1)** — Confirmed Swagger UI at `/api-docs` (`SwaggerUIBundle`).
10. `sensitive_paths/sensitive_path_exposed` (`/metrics`): **TP (attribution fixed)** — `target_url` now points directly to `/metrics`.

- **Attack Chain Fired (`abf31f1`):** `api_docs_to_unauthenticated_endpoint` (`high`), linking confirmed `swagger-ui-exposure` with unauthenticated `/metrics` (`prometheus-metrics-exposure` / `sensitive_path_exposed`).
- **OWASP ZAP Baseline (`juiceshop_zap.json`):** `272.82 s`, `95` URLs spidered, 3 alert types: CSP Not Set `[10038]` (Medium), Cross-Domain Misconfiguration `[10098]` (Medium), Modern Web Application `[10109]` (Info). ZAP missed `/metrics` Prometheus exposure and `/api-docs` Swagger UI.
- **Ground Truth Recall & Gaps:** Sprint 1 improved Juice Shop recall from 3/16 (`f40152e`) to 5/16 (`prometheus-metrics-exposure`, `swagger-ui-exposure`, `cors`, `headers`, `security.txt`), and captured `9` headless XHR routes (`rest/admin/application-version`, `rest/admin/application-configuration`, `rest/products/search`, `api/Challenges/`, etc.). **Missed:** `/ftp` & `/ftp/coupons_2013.md.bak` (because headless crawl on `/` alone without navigating SPA links did not queue `/ftp` into `discovered_urls`), `/rest/products/search?q=` SQLi/XSS active payload failures under current param/error patterns, and JS secret/dependency patterns in `main.js`.

---

### 3.2 DVWA (`:8081`) — Development Target

#### Pre-Sprint-1 (`f40152e`) & Current (`abf31f1`) — 6 Confirmed (`6 TP / 0 FP`)
1. `cookies/cookie_secure` (`PHPSESSID`, `/`, `medium`): **TP** — `PHPSESSID` lacks `Secure` flag over HTTPS tunnel.
2. `cookies/cookie_httponly` (`PHPSESSID`, `/`, `medium`): **TP** — `PHPSESSID` lacks `HttpOnly`.
3. `cookies/cookie_samesite` (`PHPSESSID`, `/`, `low`): **TP** — `PHPSESSID` lacks `SameSite`.
4. `cookies/cookie_secure` (`security`, `/`, `low`): **TP** — `security` cookie lacks `Secure`.
5. `cookies/cookie_httponly` (`security`, `/`, `low`): **TP** — `security` cookie lacks `HttpOnly`.
6. `cookies/cookie_samesite` (`security`, `/`, `low`): **TP** — `security` cookie lacks `SameSite`.

- **OWASP ZAP Baseline (`dvwa_zap.json`):** `58.41 s`, `29` URLs spidered, `11` passive alert types (`10038` CSP, `10020` Anti-clickjacking, `10010` Cookie No HttpOnly, `10054` SameSite, `10009` Banner Info Leak, `10023` Debug Error Messages on `/instructions.php`, `10036` Apache Server Version Leak, `10021` X-Content-Type-Options, `10111` Auth Request on `/login.php`, `10027` Suspicious Comments on `/setup.php`, `10112` Session Management).
- **Ground Truth Recall & Key Diagnostic:**
  - Direct verification via `curl` showed `GET /` and `GET /phpinfo.php` in `vulnerables/web-dvwa:latest` both return **`302 Found -> login.php`** unauthenticated (requiring setup/login before `/phpinfo.php` is served), whereas `login.php`, `setup.php`, and `instructions.php` return `200 OK`.
  - Because `crawler` / `headers` did not follow the initial `302` redirect from `/` into `/login.php` (`distinct_urls_scanned: 1`, `headers` marked `inconclusive: non_200_response`), Itadori stayed at 1/12 recall (`cookies`), whereas ZAP followed the redirect (`login.php`, `setup.php`, `instructions.php`) and reached 5/12. However, headless browser rendering on `abf31f1` **did** follow the redirect and inventoried `POST /login.php` (`source: "form"`) in `attack_surface.endpoints`.

---

### 3.3 VAmPI (`:5000`) — Hold-Out Target 1

#### Pre-Sprint-1 (`f40152e`) — 6 Confirmed (`6 TP / 0 FP`, 1 misattributed URL)
1. `sensitive_paths/sensitive_path_exposed` (`/` — `'openapi.json'`): **TP (misattributed to `/`)**.
2–6. Five missing HTTP security headers (`content_security_policy`, `strict_transport_security`, `x_content_type_options`, `frame_protection`, `referrer_policy`) on `/`: **All TP**.

#### Current (`abf31f1`) — 9 Confirmed (`9 TP / 0 FP`, clean attribution)
1. `sensitive_paths/sensitive_path_exposed` (`https://localhost:.../openapi.json`): **TP (attribution fixed)**.
2–6. Five missing HTTP security headers on `/`: **All TP**, `auth_context="unauthenticated"`.
7. `rule_engine/openapi-json-exposure` (`/`): **TP (NEW in Sprint 1)** — Confirmed OpenAPI 3 JSON schema (`"openapi": "3..."`).
8. `rule_engine/openapi-yaml-exposure` (`/`): **TP (NEW in Sprint 1)** — Confirmed OpenAPI YAML schema (`/openapi3.yml` / `/swagger.yaml`).
9. `rule_engine/werkzeug-console-exposure` (`/` -> `/console`, `critical`, `exploitable_by_anyone: True`): **TP (NEW in Sprint 1 — with nuance)** — Verified live (`GET /console -> 200 OK`, `Console // Werkzeug Debugger`, `EVALEX = true`). *Nuance:* The console HTML includes `<div class="pin-prompt">Console Locked` (`EVALEX_TRUSTED = false`), so unauthenticated arbitrary code execution requires leaking the Werkzeug startup PIN; still, exposing the interactive debugger in debug mode is a real security exposure (no false positive).

- **Endpoint Inventory (`abf31f1`):** **`14 / 14` (100%)** of VAmPI's OpenAPI REST endpoints extracted passively from the already-fetched OpenAPI spec (`GET /`, `GET /createdb`, `GET/POST /books/v1`, `GET /books/v1/{book_title}`, `GET /me`, `GET /users/v1`, `GET /users/v1/_debug`, `POST /users/v1/login`, `POST /users/v1/register`, `GET/DELETE /users/v1/{username}`, `PUT /users/v1/{username}/email`, `PUT /users/v1/{username}/password`).
- **Attack Chain (`abf31f1`):** `api_docs_to_unauthenticated_endpoint` (`critical`), combining confirmed OpenAPI docs with confirmed `/console` (`werkzeug-console-exposure`).
- **OWASP ZAP Baseline (`vampi_zap.json`):** `48.32 s`, `3` URLs (`/`, `robots.txt`, `sitemap.xml`), only 2 passive alerts (`10036` Server header `Werkzeug/2.2.3 Python/3.11.15`, `10021` `X-Content-Type-Options` Missing). ZAP missed OpenAPI JSON/YAML specs, all `14` API endpoints, and the Werkzeug `/console` debugger.

---

### 3.4 OWASP crAPI (`:8888`) — Hold-Out Target 2

#### Pre-Sprint-1 (`f40152e`) — 7 Confirmed (`7 TP / 0 FP`, 1 misattributed URL)
1. `sensitive_paths/sensitive_path_exposed` (`/` — `'.env'`): **TP (misattributed to `/`)**. Verified via `curl -sI http://127.0.0.1:8888/.env` (`200 OK`, `Server: openresty/1.27.1.2`, `Content-Type: application/octet-stream`, `Content-Length: 201`).
2–6. Five missing HTTP security headers (`content_security_policy`, `strict_transport_security`, `x_content_type_options`, `frame_protection`, `referrer_policy`) on `/`: **All TP**.
7. `rule_engine/env-file-exposure` (`/`): **TP** — Verified `/.env` matches `KEY=value` regex with non-HTML content.

#### Current (`abf31f1`) — 7 Confirmed (`7 TP / 0 FP`, clean attribution)
1–7. Identical 7 TPs (`sensitive_path_exposed` now accurately attributed to `/.env`, `env-file-exposure` rule, 5 headers), all tagged `auth_context="unauthenticated"`, with **`2` findings (`sensitive_path_exposed` `/.env` & `env-file-exposure`) surfaced in `exploitable_by_anyone` (`high`)**, and **0 false positives** across all 61 rules despite crAPI's React/OpenResty SPA `index.html` catch-all fallback.

- **Endpoint Inventory (`abf31f1`):** `0` endpoints (`distinct_urls_scanned: 1`, `js_dependency_detection: scripts_found_count=1`). Even though `crAPI`'s landing page serves `/static/js/main.8c78208c.js` (observed in ZAP's output), unauthenticated `/` does not fire backend XHR calls before login and the static crawler was bypassed when `headless: true`, leaving `main.8c78208c.js` unmined by `jsminer`.
- **OWASP ZAP Baseline (`crapi_zap.json`):** `82.65 s`, `7` unique URLs, 6 alert types (`10038` CSP, `10020` Anti-clickjacking, `10036` OpenResty version banner, `10096` Unix Timestamp Disclosure in `main.8c78208c.js`, `10021` X-Content-Type-Options, `10109` Modern Web Application). ZAP missed `/.env` (`Content-Length: 201`), which Itadori caught cleanly and marked `exploitable_by_anyone`.

---

## 4. Hold-Out vs. Development Gains (Requirement 4.3)

**Plain Verdict:**
- **Hold-out gains on `crAPI` ARE smaller than development gains.** On `crAPI`, Sprint 1 added **+0 new confirmed exposures** (`7 -> 7`, `+0.0` pp recall) and **+0 discovered endpoints** (vs. **+2 exposures** / **+12.5 pp** recall and **+9 endpoints** on `Juice Shop`, and **+1 form endpoint** / errors `9 -> 0` on `DVWA`), while improving attribution accuracy (`/.env`), SPA catch-all safety (0 FPs across 61 rules), and `exploitable_by_anyone` prioritization.
- **Hold-out gains on `VAmPI` EXCEEDED development gains.** On `VAmPI`, Sprint 1 increased confirmed exposures from **6 -> 9 (+50%, +33.4 pp recall)** including a `critical` Werkzeug `/console` debugger exposure, increased endpoint inventory from **0 -> 14 (100% of OpenAPI operations)**, and generated a `critical` `api_docs_to_unauthenticated_endpoint` attack chain — outperforming both development targets and OWASP ZAP (`11.1%` recall).
- **Overall Assessment:** Sprint 1 did **not** overfit to Juice Shop/DVWA — its expanded rule catalog, passive OpenAPI parsing, catch-all soft-404 suppression, and attack-chaining generalized directly to `VAmPI` and protected `crAPI` from FPs. However, **crAPI exposes the exact remaining pre-Parameterizer boundary**: unauthenticated headless SPAs that neither expose OpenAPI docs nor trigger API XHRs on `/` without logging in or mining referenced static `.js` bundles (`main.*.js`) still yield zero `attack_surface.endpoints`, and authenticated/typed-JSON API Top 10 flaws cannot be tested until the Endpoint-Model + Parameterizer + Auth sprint.

---

## 5. Remaining Concrete Bugs / Follow-Up Items Surfaced by Measurement

1. **`bench_runner.py` `SSL_CERT_FILE` blocks online NVD/KEV (`2.4`):** Overriding `SSL_CERT_FILE` globally with the lab CA breaks outbound HTTPS to NVD/CISA during `Enricher.run()`. Keeping `SSL_CERT_FILE` scoped to `PinnedTransport` (or pre-populating `intel-cache`) will unlock `known_vulnerable_version_candidate` findings (e.g., DVWA Apache `2.4.25`).
2. **Root `302` redirect stops unauthenticated crawl (`DVWA`):** When `GET /` responds with `302 Found -> login.php`, `crawler` records `urls=1` and `headers` skips non-200 responses, missing `/login.php`, `/setup.php`, and `/instructions.php`.
3. **Headless mode skips static JS bundle mining (`crAPI`, `Juice Shop /ftp`):** `crawler_headless` only logs runtime XHRs fired on initial `/` load, leaving referenced webpack chunks (`/static/js/main.*.js`) unmined by `jsminer` / `secrets_scan` and static links like Juice Shop `/ftp` uncovered unless clicked.
4. **Werkzeug PIN-lock nuance (`werkzeug-console-exposure`):** Consider checking for `Console Locked` / `EVALEX_TRUSTED = false` vs pinless `EVALEX = true` so severity/rationale distinguishes PIN-protected vs unauthenticated RCE.
