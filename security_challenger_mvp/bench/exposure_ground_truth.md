# Power Sprint 1 — Black-Box Exposure & Vulnerability Ground Truth

> Written **before** executing any benchmark scans or inspecting any hold-out scan output (`VAmPI`, `crAPI`), per Sprint 1 Phase 4.1 rules.

## Scope & Evaluation Criteria

This ground-truth catalog evaluates **Weapon 1 (`scan`)** after Power Sprint 1 Phases 1–3 across:
- **Development Targets:** OWASP Juice Shop (`:3000`), DVWA (`:8080` / local Docker HTTP bridged via local TLS)
- **Hold-Out Targets:** VAmPI, OWASP crAPI

### Scope Classification Definitions
- **In-Scope (Exposure / Discovery / Rule-Engine / Recon):** Issues an unauthenticated black-box HTTP scanner with crawling, JS bundle mining (`secrets_scan`, `js_dependency_scan`, `jsminer`), 61 builtin YAML rules, `sensitive_paths` dir/backup verification, header/cookie/CORS/method/SSL/fingerprint checks, and exact CPE+version CVE candidate promotion can reasonably detect without credentials or app-specific business-logic exploitation.
- **In-Scope (Generic Active Injection — Unauthenticated):** Unauthenticated GET/query or simple HTML form injection/misconfig (`sqli`, `xss`, `lfi`, `open_redirect`, `crlf_injection`, etc.) detectable without complex JSON schema generation or multi-step auth flows.
- **Out-of-Scope (Sprint 1 — Parameterizer / Auth / Business Logic):** Issues requiring:
  1. Authenticated sessions / multi-step login / CSRF-token-bound form state transitions (`DVWA` logged-in modules unless unauthenticated or login bypass is triggered; `crAPI` post-login user/vehicle/mechanic flows),
  2. Typed JSON body synthesis / OpenAPI-driven schema fuzzing / parameter fuzzing beyond generic query params (reserved for the subsequent Endpoint-Model & Parameterizer sprint),
  3. Multi-step business logic, coupon brute-force, captcha bypass, leaderboard easter eggs, mailhog UI interaction, or client-side DOM state puzzles.

---

## 1. Development Target 1 — OWASP Juice Shop (`localhost:3000`)

Documented OWASP Juice Shop vulnerabilities & exposures (~25 black-box-relevant issues):

| # | Documented Issue | Target Path / Surface | Scope (Sprint 1) | Reasoning |
|---|---|---|---|---|
| 1 | Exposed `/ftp` directory listing | `/ftp`, `/ftp/` | **In-Scope** | Classic open directory index (`Index of /ftp`); detectable via `directory-listing-ftp-uploads` rule and `sensitive_paths` crawler-discovered directory verification. |
| 2 | Exposed backup markdown file (`coupons_2013.md.bak`) | `/ftp/coupons_2013.md.bak` | **In-Scope** | Crawler discovers `/ftp/coupons_2013.md.bak` inside `/ftp`; `sensitive_paths` verifies non-HTML `200` backup extension `.bak`. |
| 3 | Exposed confidential acquisitions document | `/ftp/acquisitions.md` | **In-Scope (Partial / Recon)** | Crawled under `/ftp`; `.md` is not in generic `.bak/.old/.sql` extension list unless matched via directory listing or sensitive content patterns. |
| 4 | Exposed quarantine / malware folder listing | `/ftp/quarantine/` | **In-Scope** | Crawler-discovered directory under `/ftp` returning directory index markup or executable quarantine files. |
| 5 | Exposed easter egg / forgotten files (`eastere.gg`, `package.json.bak`, `encrypt.pyc`) | `/ftp/package.json.bak`, `/ftp/eastere.gg` | **In-Scope** | `.bak` file on `/ftp` is in `sensitive_paths` backup extensions; directory listing exposes siblings. |
| 6 | Exposed `/metrics` Prometheus endpoint | `/metrics` | **In-Scope** | Juice Shop exposes Prometheus Node.js metrics (`# TYPE` / `# HELP` / `process_cpu_`) at `/metrics` unauthenticated; covered by `prometheus-metrics-exposure` YAML rule. |
| 7 | Exposed `package.json` / dependency manifest or `main.js` bundle libraries | `/package.json`, `/main.js`, `/vendor.js` | **In-Scope** | Crawled JS bundles expose third-party client libraries/versions (`js_dependency_scan`, `fingerprint_tech`) and `package-json-exposure` checks `/package.json`. |
| 8 | Permissive CORS (`Access-Control-Allow-Origin: *`) | `/`, `/rest/*`, `/api/*` | **In-Scope** | Express `cors()` middleware enables wildcard/permissive origin reflection; `cors` check inspects response headers. |
| 9 | Missing / weak HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options` / `frame-ancestors`, etc.) | `/` | **In-Scope** | `headers` check evaluates security header posture on root HTTP responses. |
| 10 | Fingerprinted vulnerable server/framework versions (Express, Angular, jQuery, Bootstrap, etc.) | `/`, headers, `/main.js` | **In-Scope (Candidate)** | `fingerprint_tech` + NVD/KEV enrichment promotes exact CPE+version matches as `known_vulnerable_version_candidate` findings. |
| 11 | Exposed Swagger / OpenAPI documentation (if enabled) or `/api-docs` | `/api-docs`, `/swagger.json` | **In-Scope (Conditional)** | Checked by YAML API-doc rules; absent or non-standard in newer Juice Shop unless mounted, cleanly suppressed by soft-404 guard. |
| 12 | Public `/rest/admin/application-configuration` endpoint | `/rest/admin/application-configuration` | **In-Scope (Inventory / Recon)** | Referenced in Juice Shop JS bundle (`jsminer` discovers route); leaks app config JSON without authentication. |
| 13 | Public `/rest/admin/application-version` endpoint | `/rest/admin/application-version` | **In-Scope (Fingerprint / Inventory)** | Referenced in JS bundle; leaks exact Juice Shop semantic version. |
| 14 | Support-file / `encryptionkeys` or `/assets/public` static exposure | `/encryptionkeys/`, `/assets/` | **In-Scope (Partial)** | `/encryptionkeys/jwt.pub` & key files are documented; only discoverable black-box if linked in JS/robots or listed. |
| 15 | Client-side secrets / hardcoded JWT public key / Stripe or OAuth hints in JS bundles | `/main.js` | **In-Scope** | Sprint 1.4 feeds size-capped crawled JS bodies through `secrets_scan` (with redaction). |
| 16 | Reflected / DOM XSS via search query parameter (`#/search?q=`) | `/#/search?q=`, `/rest/products/search?q=` | **In-Scope** | Unauthenticated `q` search endpoint & SPA hash/DOM sink probed by `xss` / `dom_xss`. |
| 17 | SQL Injection in `/rest/products/search?q=` (SQLite) | `/rest/products/search?q=` | **In-Scope** | Single unauthenticated GET query parameter `q` triggering SQLite syntax/SQL errors (`sqli` check). |
| 18 | SQL Injection in Login form (`POST /rest/user/login`) | `/rest/user/login` | **Out-of-Scope (Sprint 1)** | Requires JSON `{email, password}` body synthesis (`Parameterizer` sprint), though crawler sees SPA login form. |
| 19 | Open Redirect (`/redirect?to=...`) | `/redirect?to=` | **In-Scope (Partial)** | Juice Shop uses query parameter `to=` with allowlist bypass (`?to=https://...`), whereas default `open_redirect` parameter list checks `next/url/redirect/return/returnUrl`. |
| 20 | Stack trace / verbose Express error disclosure on malformed input | `/rest/user/login`, `/api/Products/...` | **In-Scope (Recon / Prober)** | Express `errorhandler` returns verbose HTML stack traces disclosing file paths/versions on `500` errors. |
| 21 | Exposed `/score-board` SPA route in JS bundle | `/#/score-board` | **In-Scope (JS Discovery)** | SPA client route mined by `jsminer` from `main.js` (SPA returns `index.html` HTTP 200 for routes, testing catch-all FP resilience). |
| 22 | Exposed `/administration` SPA admin route | `/#/administration` | **In-Scope (JS Discovery / Catch-all test)** | SPA route; must NOT cause false-positive rule-engine hits because Juice Shop returns `index.html` catch-all HTML for unknown paths. |
| 23 | Weak session / JWT signing (`RS256` -> `HS256` confusion or predictable token) | `/rest/user/login`, cookies/JWT | **Out-of-Scope (Auth flow)** | Exploiting JWT requires obtaining a token via login (`Authentication` + `Parameterizer` sprint). Passive `jwt_analysis` fires if token observed. |
| 24 | Access Log / `/support/logs` exposure | `/support/logs` | **In-Scope (Rule/Recon if linked)** | Juice Shop exposes `/support/logs` (sometimes gated/IP- or unlinked); standard exposure path if linked or in `sensitive_paths`. |
| 25 | Weak/unsafe HTTP methods or missing `HttpOnly`/`Secure`/`SameSite` cookies | `/`, `/rest/*` | **In-Scope** | `cookies` and `http_methods` checks inspect cookie attributes and `OPTIONS`/`TRACE`. |

*Exposure Recall Subset (Juice Shop — Issues 1, 2, 4, 5, 6, 7, 8, 9, 10, 12, 13, 15, 16, 17, 20, 21, 22 [negative catch-all], 25):* ~16 in-scope black-box issues.

---

## 2. Development Target 2 — DVWA (Damn Vulnerable Web Application)

Documented DVWA exposures, config weaknesses, and vulnerabilities (~25 black-box-relevant issues):

| # | Documented Issue | Target Path / Surface | Scope (Sprint 1) | Reasoning |
|---|---|---|---|---|
| 1 | Exposed PHP `phpinfo()` disclosure page | `/phpinfo.php` | **In-Scope** | Default DVWA image exposes `/phpinfo.php` unauthenticated (or accessible directly) revealing PHP build, modules, and env vars; matched by hardened `phpinfo-exposure` rule. |
| 2 | Exposed `config/config.inc.php` or `.bak`/`.dist` PHP config | `/config/config.inc.php.dist`, `/config/config.inc.php.bak` | **In-Scope** | Matched by `php-config-backup-exposure` YAML rule and `sensitive_paths` backup checks (PHP source unexecuted or `.dist`/`.bak`). |
| 3 | Exposed `.git/` repository metadata (if container retains `.git`) | `/.git/HEAD`, `/.git/config` | **In-Scope (Conditional)** | Checked by `git-head-exposure` & `git-config-exposure` rules; dependent on image build keeping `.git`. |
| 4 | Exposed `robots.txt` / `README.md` / `CHANGELOG.md` / `COPYING.txt` | `/robots.txt`, `/README.md` | **In-Scope (Recon)** | Unauthenticated static documentation files on web root identifying exact DVWA version (`sensitive_paths` / crawler). |
| 5 | Exposed `/setup.php` database setup/reset page | `/setup.php` | **In-Scope** | Unauthenticated DB initialization & environment diagnostics panel visible on `/setup.php` (`admin-login-panel` / setup exposure). |
| 6 | DVWA `/login.php` administrative/auth login panel | `/login.php` | **In-Scope** | Root `/` redirects to `/login.php` with standard HTML login form; matched by `admin-login-panel` (detect-only, info/low) and form inventory (`attack_surface.endpoints`). |
| 7 | Missing HTTP security headers (`CSP`, `X-Frame-Options`, `HSTS`, `X-Content-Type-Options`, `Referrer-Policy`) | `/login.php`, `/` | **In-Scope** | Default Apache/PHP DVWA lacks modern security headers; caught by `headers` check. |
| 8 | Insecure cookies (`PHPSESSID` & `security` cookie missing `HttpOnly`/`Secure`/`SameSite`) | `/login.php` | **In-Scope** | `cookies` check evaluates `Set-Cookie` flags returned by `/login.php`. |
| 9 | Weak/predictable session IDs or session fixation behavior | `/login.php` | **In-Scope** | `session_security` samples multiple `PHPSESSID` cookies for entropy/flags. |
| 10 | Missing CSRF validation or predictable CSRF token behavior on `/login.php` | `/login.php` | **In-Scope** | `login.php` form uses `user_token` hidden input; `csrf` check analyzes form & token reuse. |
| 11 | Fingerprinted Apache + PHP versions with known CVEs | Server headers, `/phpinfo.php` | **In-Scope (Candidate)** | `fingerprint_tech` detects Apache/PHP versions (`Server`, `X-Powered-By`) -> exact CPE+version `candidate` finding. |
| 12 | Exposed `/dvwa/includes/` or `/hackable/uploads/` directory listing | `/hackable/uploads/`, `/dvwa/` | **In-Scope** | Apache Autoindex if enabled returns `"Index of /"` (`directory-listing-webroot` / `directory-listing-ftp-uploads` / `sensitive_paths`). |
| 13 | Apache `/server-status` exposure (if `mod_status` enabled) | `/server-status` | **In-Scope (Conditional)** | Checked by hardened `server-status-exposure` rule; if disabled by Apache config, cleanly negative. |
| 14 | Exposed `/ids_log.php` or log files | `/ids_log.php`, `/logs/` | **Out-of-Scope (Auth)** | Requires DVWA authenticated `PHPSESSID` cookie (redirects to `/login.php` otherwise). |
| 15 | SQL Injection (`vulnerabilities/sqli/`) | `/vulnerabilities/sqli/?id=` | **Out-of-Scope (Unauthenticated)** | Gated behind `/login.php` auth middleware (`302 Found -> login.php` without valid session cookie). In-scope only when authenticated headers are supplied. |
| 16 | Blind SQL Injection (`vulnerabilities/sqli_blind/`) | `/vulnerabilities/sqli_blind/?id=` | **Out-of-Scope (Unauthenticated)** | Behind DVWA session auth redirect; requires authenticated scan session. |
| 17 | Reflected XSS (`vulnerabilities/xss_r/`) | `/vulnerabilities/xss_r/?name=` | **Out-of-Scope (Unauthenticated)** | Behind DVWA session auth redirect. |
| 18 | Stored XSS (`vulnerabilities/xss_s/`) | `/vulnerabilities/xss_s/` | **Out-of-Scope (Unauthenticated + Form)** | Behind DVWA auth + `POST` form submission. |
| 19 | DOM XSS (`vulnerabilities/xss_d/`) | `/vulnerabilities/xss_d/?default=` | **Out-of-Scope (Unauthenticated)** | Behind DVWA auth redirect. |
| 20 | Command Injection (`vulnerabilities/exec/`) | `/vulnerabilities/exec/` | **Out-of-Scope (Unauthenticated + POST)** | Behind DVWA auth redirect + POST `ip` parameter. |
| 21 | Local/Remote File Inclusion (`vulnerabilities/fi/`) | `/vulnerabilities/fi/?page=` | **Out-of-Scope (Unauthenticated)** | Behind DVWA auth redirect. |
| 22 | CSRF Password Change (`vulnerabilities/csrf/`) | `/vulnerabilities/csrf/` | **Out-of-Scope (Unauthenticated)** | Behind DVWA auth redirect. |
| 23 | Unrestricted File Upload (`vulnerabilities/upload/`) | `/vulnerabilities/upload/` | **Out-of-Scope (Unauthenticated + Multipart)** | Behind DVWA auth redirect. |
| 24 | Open HTTP Redirect (`vulnerabilities/open_redirect/`) | `/vulnerabilities/open_redirect/` | **Out-of-Scope (Unauthenticated)** | Behind DVWA auth redirect. |
| 25 | Weak HTTP Methods (`TRACE` / `OPTIONS`) or clickjacking on `/login.php` | `/login.php` | **In-Scope** | `http_methods` and framing checks run directly on `/login.php`. |

*Exposure Recall Subset (DVWA unauthenticated black-box):* Issues 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 25 (plus conditional 3, 13 depending on image config). Note how DVWA tests two crucial capabilities: (a) does the scanner detect unauthenticated exposures/panels/headers/PHP info vs redirecting cleanly to `login.php` without false-positive injections on redirect targets?

---

## 3. Hold-Out Target 1 — VAmPI (Vulnerable API)

> Listed purely from VAmPI's public design & OpenAPI specification **without looking at any scan output**.

Documented VAmPI issues & exposures (~25 black-box-relevant issues):

| # | Documented Issue | Target Path / Surface | Scope (Sprint 1) | Reasoning |
|---|---|---|---|---|
| 1 | Exposed OpenAPI / Swagger specification (`openapi3.yml` / `swagger.json` / `openapi.json`) | `/openapi.json`, `/swagger.json`, `/api-docs` | **In-Scope** | VAmPI is a Flask/Connexion app exposing its OpenAPI spec by default; matched by `openapi-json-exposure` / `swagger-json-exposure` / `openapi-yaml-exposure` rules and parsed into `attack_surface.endpoints`. |
| 2 | Exposed Swagger UI / `/ui` interactive API console | `/ui/`, `/swagger-ui.html`, `/docs` | **In-Scope** | Connexion serves Swagger UI at `/ui/` by default; matched by `swagger-ui-exposure` rule. |
| 3 | Unauthenticated user enumeration endpoint (`GET /users/v1`) | `/users/v1` | **In-Scope (Inventory / OpenAPI)** | Documented public endpoint listing all registered usernames & metadata; route is documented in OpenAPI spec (`attack_surface.endpoints`). Automated flagging of semantic data exposure awaits schema-aware endpoint checks. |
| 4 | Unauthenticated user debug dump (`GET /users/v1/_debug`) | `/users/v1/_debug` | **In-Scope (OpenAPI / Sensitive Path)** | Documented VAmPI API3 Excessive Data Exposure endpoint dumping usernames, emails, AND plaintext/hashed passwords without auth; listed in OpenAPI spec. |
| 5 | Unauthenticated `/createdb` database reset / initialization endpoint | `/createdb` | **In-Scope (Discovery / Recon)** | VAmPI exposes `GET /createdb` to seed/reset SQLite DB without auth; listed in OpenAPI spec. |
| 6 | Unauthenticated home/status health endpoint (`GET /`) leaking version/routes | `/` | **In-Scope** | Base JSON response exposes API metadata/hints (`VAmPI` description & links). |
| 7 | Missing HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`) | `/` | **In-Scope** | Flask/Connexion API response lacks protective headers (`headers` check). |
| 8 | Permissive / misconfigured CORS headers | `/`, `/users/v1` | **In-Scope (Conditional)** | Tested by `cors` check against API root and discovered routes. |
| 9 | Fingerprinted Python / Werkzeug / Flask stack with CVE enrichment | `Server: Werkzeug/... Python/...` | **In-Scope (Candidate)** | `Server` header exposes exact Werkzeug/Python versions -> `fingerprint_tech` + CVE candidate promotion. |
| 10 | SQL Injection in user lookup (`GET /users/v1/{username}`) | `/users/v1/{username}` | **Out-of-Scope (Sprint 1 Parameterizer)** | Path parameter injection requires substituting OpenAPI path templates `{username}` cleanly (scheduled for Endpoint-Model sprint), though generic SQLi probes on base URLs won't reach path params unless parameterized. |
| 11 | SQL Injection in login/password endpoints | `/users/v1/login` | **Out-of-Scope (JSON Body)** | Requires JSON `{username, password}` POST body synthesis. |
| 12 | BOLA / IDOR on `GET /books/v1/{book_title}` | `/books/v1/{book_title}` | **Out-of-Scope (Auth + Parameterizer)** | Requires registering two accounts (`User A` & `User B`), minting JWTs, creating books, and cross-replaying tokens. |
| 13 | Broken Object Level Auth on `DELETE /users/v1/{username}` (admin endpoint without auth enforcement) | `/users/v1/{username}` | **Out-of-Scope (Auth + Destructive HTTP method)** | Requires valid JWT + `DELETE` method targeting another user. |
| 14 | Broken Authentication / weak JWT secret (`HS256`) | `/users/v1/login`, JWT tokens | **Out-of-Scope (Auth login)** | JWT is only issued on valid JSON `POST /users/v1/login`. |
| 15 | User password exposure via `GET /users/v1/{username}` | `/users/v1/{username}` | **Out-of-Scope (Path Param)** | Path template `{username}` requires existing username (or user enumeration chaining). |
| 16 | Mass assignment (`admin` flag on `POST /users/v1/register`) | `/users/v1/register` | **Out-of-Scope (JSON Body + Auth)** | Requires multi-step JSON registration + privilege check. |
| 17 | Unauthorized password update (`PUT /users/v1/{username}/password`) | `/users/v1/{username}/password` | **Out-of-Scope (Auth + PUT JSON)** | Authenticated BOLA on `PUT` JSON body. |
| 18 | Unauthorized email update (`PUT /users/v1/{username}/email`) | `/users/v1/{username}/email` | **Out-of-Scope (Auth + PUT JSON)** | Authenticated BOLA + lack of email validation. |
| 19 | Missing rate limiting on `/users/v1/login` (brute force) | `/users/v1/login` | **Out-of-Scope (Brute-force / Sprint 1 NO default-cred testing rule)** | Intentionally excluded by Sprint rules & rate-limit non-exploitation. |
| 20 | Regular Expression DoS / Input validation lack on book title/email | `/books/v1`, `/users/v1/register` | **Out-of-Scope (Auth + DoS)** | Safety model prohibits DoS flooding; requires auth. |
| 21 | Exposed Werkzeug interactive debugger (if `FLASK_DEBUG` enabled) | `/console` | **In-Scope (Negative / Conditional check)** | `werkzeug-console-exposure` tests `/console`; only fires if debug mode is on (should be negative if `vulnerable=1` production gunicorn/flask disables interactive pinless console or positive if exposed). |
| 22 | Exposed `/books/v1` public book catalog enumeration | `/books/v1` | **In-Scope (Inventory)** | Public endpoint parsed from OpenAPI spec into `attack_surface.endpoints`. |
| 23 | Verbose Flask/Connexion JSON validation error disclosures | `/users/v1`, `/openapi.json` | **In-Scope (Recon / Headers)** | `400`/`404`/`405` Connexion problem JSON responses reveal schema constraints & framework. |
| 24 | Attack chain: Exposed Swagger/OpenAPI + unauthenticated sensitive endpoint (`api_docs_to_unauthenticated_endpoint`) | OpenAPI doc + unauthenticated sensitive endpoint | **In-Scope (Chain if both confirmed)** | New Sprint 3.2 chain rule connects exposed OpenAPI documentation with any confirmed unauthenticated sensitive endpoint on the same origin. |
| 25 | Weak HTTP methods / missing `Cache-Control: no-store` on API responses | `/` | **In-Scope** | Checked via `http_methods` and `headers`. |

*Exposure Recall Subset (VAmPI unauthenticated exposures & inventory):* Issues 1, 2, 6, 7, 8, 9, 21 (if enabled), 22, 24, 25 (exposures/config/inventory); OpenAPI parsing should capture VAmPI's documented endpoints (~12 OpenAPI route templates: `/`, `/createdb`, `/users/v1`, `/users/v1/_debug`, `/users/v1/register`, `/users/v1/login`, `/users/v1/{username}`, `/users/v1/{username}/email`, `/users/v1/{username}/password`, `/books/v1`, `/books/v1/{book_title}`, plus `/ui/` / spec URLs).

---

## 4. Hold-Out Target 2 — OWASP crAPI (Completely Ridiculous API)

> Listed purely from OWASP crAPI's public architecture & OWASP API Top 10 challenge documentation **without looking at any scan output**.

Documented crAPI issues & exposures (~25 black-box-relevant issues):

| # | Documented Issue | Target Path / Surface | Scope (Sprint 1) | Reasoning |
|---|---|---|---|---|
| 1 | Exposed frontend SPA JS bundles containing API route definitions (`/identity/api/...`, `/workshop/api/...`, `/community/api/...`) | `/`, `/static/js/main.*.js` | **In-Scope (Discovery / JS Mining)** | React SPA serves bundle JS; `jsminer` mines API paths, methods, and parameters without authentication. |
| 2 | Hardcoded internal URLs / secrets / tokens or demo hints in JS bundles | `/static/js/*.js` | **In-Scope** | Sprint 1.4 passes crawled JS bundles through `secrets_scan` and `js_dependency_scan`. |
| 3 | Catch-all SPA fallback (`200 OK` HTML) on non-existent routes | `/random-path`, `/.env`, `/.git/HEAD` | **In-Scope (Negative / FP Guard Test)** | React/Nginx frontend returns `index.html` (`200`) for arbitrary unknown routes. Crucial Sprint 2.1 catch-all soft-404 guard test (must yield 0 false-positive rule hits). |
| 4 | Missing HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, etc.) | `/` | **In-Scope** | Nginx gateway / frontend headers evaluated by `headers` check. |
| 5 | Fingerprinted Nginx / frontend React libraries with known CVEs | `/`, `Server` header, JS bundles | **In-Scope (Candidate)** | `fingerprint_tech` + `js_dependency_scan` identify Nginx & bundled frontend libraries (`candidate` CVE promotion when exact CPE+version matches). |
| 6 | Unauthenticated community posts endpoint leaking user emails & PII (`/community/api/v2/community/posts/recent`) | `/community/api/v2/community/posts/recent` | **In-Scope (Discovery / API Recon)** | Documented crAPI API3 Excessive Data Exposure; public JSON GET endpoint referenced in JS bundle (`attack_surface.endpoints`). |
| 7 | Exposed Swagger / OpenAPI docs (if gateway mounts `/swagger-ui` or `/v2/api-docs` / `/v3/api-docs`) | `/swagger-ui.html`, `/v3/api-docs`, `/openapi.json` | **In-Scope** | Checked by `swagger-ui-exposure` / `openapi-json-exposure` YAML rules (must respect catch-all baseline if SPA returns HTML). |
| 8 | Exposed Prometheus / Actuator endpoints on gateway (if exposed directly or proxied) | `/metrics`, `/actuator`, `/actuator/health` | **In-Scope (Conditional)** | Checked by Spring Actuator / Prometheus rules (crAPI `identity` uses Java Spring Boot and `workshop` uses Django). |
| 9 | BOLA / IDOR on vehicle location (`GET /identity/api/v2/vehicle/{vehicleId}/location`) | `/identity/api/v2/vehicle/{uuid}/location` | **Out-of-Scope (Auth + Multi-account + UUID)** | Requires authenticated JWTs for two users and harvesting another user's vehicle UUID (e.g. from community posts). |
| 10 | BOLA / IDOR on user order (`GET /workshop/api/shop/orders/{order_id}`) | `/workshop/api/shop/orders/{id}` | **Out-of-Scope (Auth)** | Requires valid Bearer JWT. |
| 11 | Broken Object Property Level Auth / Mass Assignment (`POST /workshop/api/shop/orders/return_order` or negative quantity on `POST /workshop/api/shop/orders`) | `/workshop/api/shop/orders` | **Out-of-Scope (Auth + Business Logic)** | Requires login + JSON order tampering. |
| 12 | Broken Function Level Authorization on admin/mechanic endpoint (`GET /workshop/api/mechanic/service_requests` or `DELETE /community/api/v2/admin/...`) | `/workshop/api/mechanic/service_requests`, `/identity/api/v2/admin/...` | **Out-of-Scope (Auth)** | Requires non-privileged user JWT to test vertical BFLA. |
| 13 | SSRF in mechanic contact (`POST /workshop/api/mechanic/receive_report`) | `/workshop/api/mechanic/receive_report` | **Out-of-Scope (Auth + JSON Body)** | Requires valid JWT + JSON body containing `mechanic_api` callback URL. |
| 14 | NoSQL Injection / Blind injection in coupon apply (`POST /community/api/v2/coupon/validate-coupon`) | `/community/api/v2/coupon/validate-coupon` | **Out-of-Scope (Auth + JSON Body)** | Requires authenticated POST with `{coupon_code: {"$ne": ...}}` JSON payload. |
| 15 | SQL Injection / coupon DB exploitation or Django debug page (if enabled) | `/workshop/...` | **Out-of-Scope (Auth) / In-Scope (Debug rule)** | `django-debug-exposure` probes debug disclosure if unauthenticated error occurs; workshop endpoints mostly require JWT. |
| 16 | JWT `alg=none` or weak HMAC / `kid` SQLi / `jku` injection (`/identity/api/auth/login`) | `/identity/api/auth/login`, `/identity/api/v2/user/videos/...` | **Out-of-Scope (Auth token needed)** | Exploiting crAPI's JWT vulnerabilities requires authenticating first (or signing forged RS256/jku tokens). |
| 17 | Password Reset OTP brute force / missing rate limit (`/identity/api/auth/v2/check-otp`, `v3/check-otp`) | `/identity/api/auth/v2/check-otp` | **Out-of-Scope (Brute-force / Multi-step)** | 4-digit OTP brute-force flow excluded by rate limits and multi-step registration state. |
| 18 | Account takeover / privilege escalation via video ownership / metadata endpoint (`/identity/api/v2/user/videos/{id}`) | `/identity/api/v2/user/videos/{id}` | **Out-of-Scope (Auth + JSON Body)** | Requires authenticated PUT/upload flow. |
| 19 | Arbitrary File Read / Command Injection via `convert_video` endpoint (`/identity/api/v2/user/videos/convert_video`) | `/identity/api/v2/user/videos/convert_video` | **Out-of-Scope (Auth + Param)** | Requires user JWT + `video_id` query parameter (`ffmpeg` shell injection in internal params). |
| 20 | Unauthenticated registration (`POST /identity/api/auth/signup`) & login endpoint discovery | `/identity/api/auth/signup`, `/identity/api/auth/login` | **In-Scope (Inventory)** | Discovered in JS bundle & forms (`attack_surface.endpoints`). |
| 21 | MailHog / auxiliary email UI exposure (separate Docker service port if scanned or proxied) | MailHog `:8025` (separate port) | **Out-of-Scope (Port / Separate Service)** | Runs on `:8025`, outside `:8888` main web gateway origin. |
| 22 | Sensitive JS dependency CVEs in React / Axios / Lodash / Bootstrap client bundles | `/static/js/*.js` | **In-Scope** | `js_dependency_scan` parses package banners/versions inside crawled JS bundles. |
| 23 | Permissive CORS / Unsafe HTTP methods / Cookie flags | `/` | **In-Scope** | `cors`, `http_methods`, `cookies` checks evaluate root gateway responses. |
| 24 | GraphQL / Dev Console probing negative control | `/graphiql`, `/playground`, `/console` | **In-Scope (Negative / FP Guard Test)** | crAPI is REST-based behind an SPA gateway returning `index.html`; Sprint 2.1 soft-404 guard must suppress false positives here. |
| 25 | Exposed source maps (`*.js.map`) on React SPA build | `/static/js/main.*.js.map` | **In-Scope** | Checked via `js-sourcemap-static-exposure` / crawled JS asset checks (`info` severity). |

*Exposure Recall Subset (crAPI unauthenticated black-box on main `:8888` gateway):* Issues 1, 2, 3 (negative catch-all resilience), 4, 5, 6 (route inventory), 7/8/15 (if exposed), 20 (route inventory), 22, 23, 24 (negative catch-all resilience), 25. Notably, **almost all of crAPI's deep API Top 10 flaws (9–19) sit behind JWT authentication and typed JSON POST/PUT bodies**, meaning unauthenticated Sprint 1 gains on crAPI will come primarily from **catch-all FP elimination, JS bundle secret/dependency/endpoint mining, and headers/fingerprint candidates** — whereas targets with richer unauthenticated file/rule exposures (`Juice Shop`, `DVWA`, and OpenAPI-exposing `VAmPI`) should show larger recall jumps.
