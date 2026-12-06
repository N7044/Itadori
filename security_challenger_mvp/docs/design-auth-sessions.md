# Design Document: Authenticated Sessions & Multi-Identity Testing (`Phase 2`)

**Status:** Design Only (pending approval before Phase `4c` / `4e` implementation)  
**Target Modules:** `src/challenger/config.py`, `src/challenger/discovery/auth.py`, `src/challenger/crawler.py`, `src/challenger/crawler_headless.py`, `src/challenger/checks/base.py`, `src/challenger/runner.py`, `src/challenger/checks/jwt_security.py`, `src/challenger/checks/idor.py`, `src/challenger/checks/multi_account_idor.py`

---

## 1. Goals & Problem Statement

Today, authenticated scanning in Security Challenger / Itadori is fragmented:
- `AuthConfig` (`src/challenger/config.py`) only supports `application/x-www-form-urlencoded` form login (`perform_form_login` in `src/challenger/discovery/auth.py`) and only threads captured `Set-Cookie` headers inside `crawler.py` and `crawler_headless.py`.
- `runner.py` builds `CheckContext` (`src/challenger/checks/base.py`) without any runtime session registry, so active checks (`sqli`, `xss`, `idor`, `jwt_security`, etc.) execute **unauthenticated** unless static `auth_headers` were pasted into individual check configs.
- Modern SPAs & REST APIs (OWASP Juice Shop `/rest/user/login`, OWASP crAPI `/identity/api/auth/login`, VAmPI `/users/v1/login`) return bearer JWTs in JSON response bodies and/or store them in browser `localStorage`/`sessionStorage`, rather than setting classic session cookies.
- `multi_account_idor` currently emits `accounts_not_configured` (`inconclusive`) whenever `path`, `account_a_headers`, and `account_b_headers` are not manually filled in beforehand.

This design unifies JSON/API login, form login, headless storage token capture, origin-scoped session injection onto `CheckContext`, multi-identity (`Account A` / `Account B`) orchestration, `jwt_security` token sourcing, and REST path-ID mutation for `idor`, while strictly preserving scope boundaries and secret redaction.

---

## 2. Login Configuration (`JSON/API` + Classic Form)

Extend `AuthConfig` in `src/challenger/config.py` in a strictly backward-compatible way (existing `enabled`, `login_url`, `username`, `password`, `username_field`, `password_field`, `extra_fields`, `success_regex` stay valid unchanged).

### Proposed Schema Additions

```python
class AuthIdentityConfig(StrictModel):
    enabled: bool = False
    mode: Literal["auto", "form", "json"] = "auto"
    login_url: str = ""
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    username: str = ""          # supports ${ENV:VAR}
    password: str = ""          # supports ${ENV:VAR}
    username_field: str = "email"
    password_field: str = "password"
    extra_fields: dict[str, Any] = Field(default_factory=dict)
    # JSON/API login extensions:
    body_template: str | dict[str, Any] | None = None
    token_json_path: str | None = None          # e.g. "authentication.token" or "token"
    token_response_header: str | None = None    # e.g. "Authorization" or "X-Auth-Token"
    token_header_name: str = "Authorization"
    token_prefix: str = "Bearer "
    # Pre-POST CSRF extraction (e.g. DVWA user_token): deterministic GET -> parse -> POST flow
    csrf_field: str | None = None               # e.g. "user_token"
    csrf_url: str | None = None                 # defaults to login_url when None
    csrf_header_name: str | None = None         # optional header injection in addition to body field
    # Headless SPA fallback hints:
    storage_keys: list[str] = Field(
        default_factory=lambda: ["token", "access_token", "jwt", "authToken"]
    )
    success_regex: str | None = None
```

And on `AuthConfig(AuthIdentityConfig)`:
- Add `secondary_accounts: dict[str, AuthIdentityConfig] = Field(default_factory=dict)` (e.g. key `"account_b"`, while primary `AuthConfig` acts as `"account_a"` / `"primary"`).
- Add top-level optional `auth: AuthConfig | None = None` on `AppConfig` alongside `crawler.auth`, resolving primary auth as `config.auth or config.crawler.auth` so auth works even when `crawler.enabled` is false (existing `crawler.auth` continues to work unchanged).

### Mode & Body Resolution Rules
1. `mode="auto"`: resolves to `"json"` if `body_template is not None`, `token_json_path is not None`, or `token_response_header is not None`; otherwise `"form"`.
2. **`"json"` mode:**
   - If `body_template` is a `dict`, recursively substitute placeholders `"${username}"` and `"${password}"` (plus `${extra_fields.<k>}`). If `body_template` is a JSON `str`, parse/substitute safely (replacing string tokens rather than unsafe `str.format`).
   - If `body_template` is `None`, build `{username_field: username, password_field: password, **extra_fields}`.
   - Encode via `json.dumps(...)` and send with `Content-Type: application/json`, `Accept: application/json`.
3. **`"form"` mode:** Preserves exact existing `perform_form_login` behavior (`application/x-www-form-urlencoded`).
4. **Validation (`model_validator`):**
   - Reject CR/LF/NUL in `token_header_name`, `token_prefix`, and header strings.
   - Require `login_url` to start with `http://` or `https://` when `enabled=True`.
   - Never guess credentials or try default passwords: `username` and `password` must be explicitly configured (or populated via `${ENV:VAR}` substitution).

---

## 3. Cookie & Token Capture (HTTP + Headless Browser)

Extend `AuthSession` (`src/challenger/discovery/auth.py`) to capture both cookies and header tokens purely in memory:

```python
@dataclass
class AuthSession:
    success: bool
    detail: str
    mode: str = "form_post"               # form_post | json_api | browser
    origin: str = ""                      # scheme://host:port of login endpoint
    cookie_header: str = ""
    cookie_names: list[str] = field(default_factory=list)
    auth_headers: dict[str, str] = field(default_factory=dict)  # e.g. {"Authorization": "Bearer ..."}
    captured_token: str | None = None     # raw token in memory only (for jwt_security / redaction)
    token_source: str | None = None       # "json:authentication.token" | "cookie:token" | "localStorage:token"
    storage_keys_found: list[str] = field(default_factory=list)
    status_code: int | None = None
    final_url: str | None = None
```

### 3.1 Static Transport Capture & CSRF Pre-Fetch (`perform_login(transport, auth)`)

**Committed DVWA / CSRF-Form Login Mechanism (Single Canonical Flow):**
CSRF-protected form logins (such as DVWA `login.php` requiring `user_token`) use an **automatic `GET`-then-extract-then-`POST` pre-fetch flow inside `perform_login()` over `PinnedTransport`**, NOT forced headless browser fallback. Consequently, CSRF-protected login **works identically whether `crawler.headless` is `true` or `false`** and never forces Chromium on.

Exact step-by-step sequence when `auth.csrf_field` is non-empty (e.g. `"user_token"`):
1. `GET` `auth.csrf_url or auth.login_url` via `PinnedTransport` (`follow_redirects=True`, gated by `login_target_from_url` -> `check_target`).
2. Harvest any `Set-Cookie` headers issued on the `GET` response via `cookie_header_value(...)` (e.g. DVWA's `PHPSESSID` + `security` cookies, to which `user_token` is server-bound).
3. Parse the `GET` HTML body using the existing `FormExtractor` (`src/challenger/discovery/forms.py`) and locate the first `<input>` matching `InputField.name == auth.csrf_field` (searching forms targeting `login_url` first, then all page forms). If markup attribute ordering or broken HTML prevents `FormExtractor` from extracting it, apply a fallback attribute-pair regex matching `name=["']<csrf_field>["']` and `value=["']([^"']*)["']` in either attribute order on the same `<input ...>` tag.
4. If no token value is extracted, return `AuthSession(success=False, detail=f"csrf field '{auth.csrf_field}' not found on login page")` without firing the `POST`.
5. Execute `POST auth.login_url` passing `Cookie: <pre_get_cookies>` and inserting `{auth.csrf_field: extracted_token}` into `form_fields` (for `"form"` mode) or substituting `${csrf_token}` in `body_template` / sending `auth.csrf_header_name` (for `"json"` mode). Merge post-`POST` `Set-Cookie` pairs onto pre-`GET` cookies (post-login values overwrite matching cookie names).

Token & Cookie Extraction after `POST`:
1. Always harvest `Set-Cookie` headers via `cookie_header_value(response.get_all("Set-Cookie"))` (merged over any pre-`GET` session cookies).
2. If `token_json_path` is set (or `mode == "json"`):
   - Parse response body JSON safely; traverse dotted path `token_json_path` (supporting nested object keys and integer list segments, e.g. `data.0.token`).
   - Format `header_val = f"{auth.token_prefix}{raw_token}"` and store `auth_headers[auth.token_header_name] = header_val`, `captured_token = raw_token`, `token_source = f"json:{auth.token_json_path}"`.
3. If `token_response_header` is set:
   - Read matching response header; strip prefix if normalizing for `captured_token`, and store `{auth.token_header_name: ...}`.
4. **Success evaluation:**
   - If `success_regex` is set: require regex match on `final_url` or decoded body AND HTTP `< 400`.
   - Else in `"json"` mode: require HTTP `2xx` AND (`captured_token` or `cookie_header` present).
   - Else in `"form"` mode: require `bool(cookie_header)` (or HTTP `2xx`/`3xx` with cookies, matching current behavior).

### 3.2 Headless Browser Capture (`src/challenger/crawler_headless.py`)
In `_perform_browser_login(...)`:
1. Support both interactive form submission (`mode="form"`) and in-browser `fetch(auth.login_url, ...)` JSON login (`mode="json"`) if headless is enabled so `localStorage`/`sessionStorage`/HttpOnly cookies are populated directly inside Playwright's `BrowserContext`.
2. Capture `context.cookies()` -> build `cookie_header` + `cookie_names` scoped to `origin`.
3. Evaluate safely inside page context (scoped strictly to the login `origin` page, never cross-origin):
   ```javascript
   (() => ({
     local: Object.entries(window.localStorage || {}),
     session: Object.entries(window.sessionStorage || {})
   }))()
   ```
   - Inspect keys matching `auth.storage_keys` (or JWT-formatted values `eyJ...` when key is in allowlist/storage inspection) to extract `captured_token` and populate `auth_headers[auth.token_header_name]`.
   - If `token_json_path` is set and an in-browser JSON login response occurred, intercept the login response payload before falling back to `localStorage`/`sessionStorage`.
4. **Strict separation:** `CrawlResult.auth_evidence` stays a redacted metadata dictionary (cookie **names**, storage **key names**, mode, status, success boolean). Raw session material returns via an internal non-persisted field (`CrawlResult.auth_session: AuthSession | None`, `repr=False`) so it is never serialized to reports or observations.

---

## 4. Per-Origin Attachment to `CheckContext` & Transport Isolation

### 4.1 `OriginSessionRegistry` (In-Memory, Origin-Keyed)
Add a lightweight registry keyed strictly by canonical origin `(scheme, hostname, port)` (`Target.origin`):

```python
@dataclass
class OriginSessionRegistry:
    # origin -> {identity_name: AuthSession} (default primary key: "account_a")
    by_origin: dict[str, dict[str, AuthSession]] = field(default_factory=dict)

    def headers_for(self, origin: str, identity: str = "account_a") -> dict[str, str]: ...
    def session_for(self, origin: str, identity: str = "account_a") -> AuthSession | None: ...
    def active_secrets(self) -> set[str]: ...  # fed into redact_line_multi()
```

### 4.2 `CheckContext` Wiring (`src/challenger/checks/base.py` & `runner.py`)
1. `runner.py` bootstraps login sessions once before crawling/scanning (reusing successful crawl `AuthSession` when `crawler` already logged in, or executing `perform_login` directly when crawler is disabled) and registers them under the login target's `origin`.
2. Wrap `transport` with a thin origin-scoped adapter (`SessionAwareTransport`) **or** attach `sessions: OriginSessionRegistry | None` onto `CheckContext`:
   - **Recommended hybrid:**
     - Pass a `SessionAwareTransport` wrapper to authenticated `CheckContext` instances whose `request(method, target, *, headers=None, body=None, follow_redirects=False, unauthenticated: bool = False)` injects `session.cookie_header` and `session.auth_headers` **only when**:
       1. `unauthenticated` is `False`, AND
       2. `target.origin == bound_origin` (where `bound_origin` is the origin the session authenticated against), AND
       3. the caller did not already explicitly override `Authorization` or `Cookie` headers.
     - Explicit caller headers (`idor` Account A headers, `multi_account_idor` Account B headers, `jwt_security` forged `alg=none` header) always take precedence for those specific header keys.
     - On `follow_redirects=True` inside `PinnedTransport.request`, auto-injected auth headers MUST NOT be forwarded across an origin change (`new_target.origin != origin_target.origin`), preventing credential leakage via open redirects.
3. **Target isolation in multi-target runs:**
   - Suppose `config.targets = ["https://app-a.example/", "https://app-b.example/"]`.
   - Because `OriginSessionRegistry` indexes by `target.origin`, a session obtained from `https://app-a.example` is **never** sent to `https://app-b.example` (even within the same `run_scan()` call).
4. **Finding `auth_context` resolution (`runner.py:_resolve_auth_context`):**
   - Pass active session status into `_resolve_auth_context(config, finding, active_origins)` so findings discovered while `target.origin` had an active `AuthSession` (`success=True`) are tagged `auth_context = "authenticated"` centrally, unless the check itself emitted `auth_context = "unauthenticated"` (for negative-control checks) or `"cross_account"` (`multi_account_idor`).

---

## 5. Multi-Identity Support (`Account A` & `Account B`)

Currently `MultiAccountIDORConfig` (`src/challenger/config.py`) accepts manual `account_a_headers` / `account_b_headers` and a single manual `path`.

### Automatic Account A / Account B Resolution
1. In `runner.py`, if `auth.enabled` and `auth.secondary_accounts.get("account_b")` is configured (and `account_b.enabled`):
   - Run `session_a = perform_login(transport, primary_auth)` -> if `session_a.success`, register under `origin -> "account_a"`.
   - Run `session_b = perform_login(transport, account_b_auth)` -> record failed or succeeded `AuthSession` metadata (`by_origin_all` / `session_for(origin, "account_b", include_failed=True)`), registering live headers ONLY when `session_b.success` is `True`.
   - Emit separate `Observation(check="auth", kind="auth_login", evidence={..., "identity": "account_a"})` and `Observation(check="auth", kind="auth_login", evidence={..., "identity": "account_b", "success": session_b.success, "detail": session_b.detail, ...})`.
2. **Concrete `account_b` login failure handling (exact execution path — zero silent skips):**
   - **Step A (`runner.py`):** If `session_b.success` is `False` (wrong credentials, HTTP 500, timeout, missing CSRF field, or missing token/cookie), `runner.py`:
     1. Keeps `session_a` active (so all single-account authenticated checks — `sqli`, `xss`, `idor`, `jwt_security`, etc. — execute normally against `account_a`).
     2. Appends a structured warning (`stage="auth_account_b"`, `error_class="AuthLoginFailed"`, redacted `detail`) to `crawl_warnings` / `config_summary["warnings"]` and emits it in `crawler_warning` / `auth_login` observations so every report surfaces the exact reason `account_b` could not authenticate.
     3. Does **NOT** abort the scan and does **NOT** register `account_b` headers on `OriginSessionRegistry` (`headers_for(origin, "account_b")` returns `{}`).
   - **Step B (`MultiAccountIDORCheck.run(ctx)` in `src/challenger/checks/multi_account_idor.py`):**
     1. Resolves manual `cfg.account_b_headers` OR `ctx.sessions.headers_for(ctx.target.origin, "account_b")`.
     2. Inspects `failed_b = ctx.sessions.session_for(ctx.target.origin, "account_b", include_failed=True)` when `not headers_b`:
     3. If `failed_b is not None and not failed_b.success` (Account B was explicitly enabled & configured, and login failed):
        - `MultiAccountIDORCheck` **must NOT silently return empty `CheckResult()`** and **must NOT probe unauthenticated requests as if they were Account B**.
        - Instead, it emits an explicit `Observation(kind="multi_account_bola_probe", evidence={"account_b_login_success": False, "detail": failed_b.detail, "degraded_to_single_account": True})` AND an explicit `Finding` with `status=FindingStatus.inconclusive`, `severity=None`, `confidence=Confidence.high`, `reason_code="account_b_login_failed"`, `rationale=f"Multi-account BOLA testing skipped cross-account swap because Account B login failed ({failed_b.detail}); single-account checks continued with Account A."`.
     4. Meanwhile, `IDORCheck` (`checks/idor.py`) continues testing single-account numeric/path IDOR using `session_a`, cleanly preserving single-account detection without false positives.
3. **`multi_account_idor` normal credential & target resolution (when both Account A & B succeed):**
   - **Credential resolution order:**
     1. Use `ctx.sessions.headers_for(ctx.target.origin, "account_a")` and `"account_b"` when available.
     2. Fall back to `cfg.account_a_headers` / `cfg.account_b_headers` (100% backward compatible with existing configs/tests).
   - **Automatic target/path selection when `cfg.path` is `None`:**
     - With live Account A + Account B sessions, if `cfg.path` is `None`, inspect Account A's crawled `ctx.discovered_urls` / `attack_surface.endpoints` (read-only URLs carrying numeric/UUID path segments or ID-like query params that returned `200` under Account A) up to a strict cap (`max_auto_paths = 5`) and test each `(Account A, Account B, Anonymous)` triplet. If no ID-bearing path exists on the crawled target, emit `Finding(status=FindingStatus.inconclusive, reason_code="no_id_bearing_paths_discovered")` instead of silently skipping.
   - **Future generalized cross-account check:**
     - Phase `4e` can generalize the 3-way `(Account A -> 200, Anonymous -> 401/403, Account B -> diff vs A)` comparison across GET endpoints discovered exclusively or parameterized during Account A's authenticated crawl, suppressing noisy user-profile/shared-catalog hits via the existing B-identity marker heuristic.

---

## 6. `jwt_security` Sourcing Live Login Tokens

Currently `JWTSecurityCheck` (`src/challenger/checks/jwt_security.py`) only searches `ctx.response` (`_find_tokens(baseline)`), so login-obtained bearer JWTs on APIs (`VAmPI`, `Juice Shop`, `crAPI`) are never tested.

### Proposed Integration
1. Keep `_find_tokens(baseline)` intact (preserving all unauthenticated response tests).
2. Add `_find_session_tokens(ctx) -> list[dict]` inspecting `ctx.sessions.session_for(ctx.target.origin)`:
   - If `session.captured_token` matches `_JWT_RE`, emit `{token, source: f"login:{session.token_source}", location: "authorization" (or ("authorization_header", session.auth_header_name))}`.
   - If any cookie in `session.cookie_header` has a JWT value (`_JWT_RE`), emit `{token, source: f"login_cookie:{cname}", location: ("cookie", cname)}`.
3. Deduplicate tokens by SHA-256 across `baseline` + `sessions`, maintaining the existing bound (`tokens[:3]`).
4. For `alg=none` replay (Test 2 in `jwt_security.py`):
   - **Target endpoint selection:** If `ctx.target` itself returns `200` to anonymous requests (e.g. `/` SPA HTML shell), `anon_rejected_401_403` fails cleanly as `inconclusive`. When `ctx.discovered_urls` / `attack_surface.endpoints` includes an endpoint known to require auth (or when testing protected endpoints reached during authenticated crawl), `anon_resp` returns `401/403` and `orig_resp` returns `200`, allowing real `alg=none` confirmation!
   - Keep `auth_header_name` & `token_prefix` from `session` so non-`Bearer` custom headers are forged cleanly in the exact same transport position.
   - Maintain strict redaction invariant: `Observation.evidence` records `algorithm`, `token_source`, and `secret_sha256`/`secret_length` — NEVER the JWT string itself.

---

## 7. REST Path-ID Mutation for `idor`

Currently `src/challenger/checks/idor.py` only inspects query parameters (`dict(base_qsl).get(param)`).

### Proposed Path-ID Discovery & Mutation
1. **Path-segment matching:**
   - Parse `ctx.target.path` segments (`[s for s in path.split("/") if s]`).
   - Identify candidate numeric segments (`seg.isdigit()`), e.g., `/rest/basket/6`, `/api/v1/orders/42`, `/users/10/receipt`.
   - **Exclusions to prevent FPs:** Skip API version segments (`v1`, `v2`, or segments matching `^[0-9]{4}$` in blog date paths `/2026/05/` unless preceded by resource nouns, configurable/heuristic skip for date URLs if desired) and cap mutations per path segment (`v-1`, `v+1`, same 2-request budget per segment!).
2. **Authenticated vs. Anonymous Baseline Differential (unchanged safety contract):**
   - Step 1: Send unauthenticated request (`headers=[]`, bypassing `ctx.sessions`) -> inspect `anon_requires_auth = _auth_challenged(anon_baseline)` (`401`, `403`, or login redirect).
   - Step 2: Obtain authenticated baseline using `ctx.sessions.headers_for(ctx.target.origin)` (falling back to `_configured_auth_headers(ctx, cfg)`).
   - Step 3: Probe neighbor path URLs (e.g. `/rest/basket/5`, `/rest/basket/7`) with the authenticated session -> run the same `soft404` and distinct-SHA256-body checks.
   - **Verdict discipline:**
     - `confirmed` (`HIGH`, `auth_context="authenticated"`): ONLY if `anon_requires_auth` is `True` AND authenticated baseline is `200` AND neighbor IDs return distinct non-soft404 `200` bodies (or Account B returns Account A's private basket).
     - Otherwise `candidate` (`idor_public_or_unknown_privacy`, `LOW`/`MEDIUM`) or `rejected` (identical / soft-404 / 403 neighbor access properly denied!).

---

## 8. Secrets Handling & Zero Plaintext Persistence

**Non-negotiable invariant:** Captured passwords, cookies, and bearer tokens MUST NEVER touch disk in plaintext (JSON, SARIF, HTML, Markdown, TXT, PDF reports, Python `logging`, or `scans.sqlite3`).

1. **In-memory only:** `AuthSession` (`cookie_header`, `auth_headers`, `captured_token`) and `OriginSessionRegistry` stay exclusively in RAM for the duration of `run_scan()`. `AuditEvent` (`src/challenger/audit.py`) already omits all headers/cookies/bodies.
2. **Global report & observation scrubber:**
   - Register all runtime secrets (`auth.username`? No — passwords, `cookie_header` values, `captured_token`, full `auth_headers` values, Account B secrets) into a scan-scoped secret set.
   - Reuse `redact_line_multi(text, secret_set)` (`src/challenger/secrets/redact.py`) in a central `runner.py` sanitization pass over `observations`, `findings` (`rationale`, `title`, `evidence`), and `crawl_warnings` BEFORE calling `Storage.save_report(...)` or `write_*` renderers.
   - `AuthSession.evidence()` reports only `cookie_names`, `token_source`, and `redact_secret(token)` (`preview` + `sha256` + `length` for tokens `> 8` chars, or `"[REDACTED]"`).
3. **Config persistence scrubbing:**
   - Any saved `resolved_config.yaml` / report `config_summary` omits or masks `auth.password`, `auth.extra_fields` secrets, `auth_headers`, and `account_*_headers` (`"[REDACTED]"`).
4. **Zero raw session leakage via crawler warnings / HTTP exceptions:**
   - `record_crawler_warning` / `make_error_finding` messages run through `redact_line_multi` so HTTP library exceptions can never echo an `Authorization` header to logs or reports.

---

## 9. Interaction with Scope / `allowed_hosts` / Safety Model

1. **`login_url` policy gate:**
   - Both static (`login_target_from_url` -> `check_target`) and headless (`is_browser_request_allowed` + `check_target`) validate `login_url` against `scope.allowed_hosts`, `scope.allowed_schemes` (`https` required on `PinnedTransport`), and `scope.allowed_ports_by_scheme` before opening any socket or navigating.
   - Even if `login_url` returns a redirect (`302 Location: https://sso.external.invalid/...`), `PinnedTransport` (`max_redirects`, `PolicyError`) and headless `_route_handler` abort any hop outside `config.scope.allowed_hosts`.
2. **Origin-bound replay:** Credentials captured from `origin_A` are NEVER attached to requests for `origin_B` (even if both hosts are in `allowed_hosts`).
3. **Authorization & Binding Vow untouched:**
   - Authenticated scanning still requires `config.authorization.acknowledged = True`.
   - Zero brute-force or credential stuffing: login runs once per configured identity (`account_a`, optional `account_b`), with zero password mutation.
   - Existing `lab.allow_loopback` rules remain enforced cleanly.

---

## 10. Test Strategy (Local Fixture App, Zero External Calls)

Build a dedicated local TLS test fixture app (`tests/fixtures/auth_api_server.py`, wrapping `PKIFixture` and `ThreadedTLSServer` / `ThreadingHTTPServer` with TLS):
1. **Endpoints on the fixture:**
   - `POST /login`: classic form login (`email` + `password`) -> sets `HttpOnly` cookie `sid=<session_token>` -> `302 /dashboard`.
   - `POST /api/login`: JSON login (`{"email", "password"}`) -> returns `{"authentication": {"token": "<hs256_jwt>"}}` signed with a weak secret (`"secret"`) OR strong test secret.
   - `GET /api/baskets/{id}`: requires valid session (cookie OR `Authorization: Bearer <jwt>`, returning `401` if anonymous); deliberately **vulnerable** to IDOR + cross-account BOLA (returns Account 1's private basket `{"id": 1, "owner": "alice", "secret_item": "alice_private_order"}` even when authenticated as Account 2 / `bob`).
   - `GET /api/orders/{id}`: requires valid session AND enforces ownership (`bob` requesting Alice's order `/api/orders/1` returns `403`, `/api/orders/2` returns `200`).
   - `/spa-login`: optional headless fixture storing JWT in `window.localStorage.setItem("token", ...)` upon login submit.
2. **Required test assertions (Phase `4c` & `4e`):**
   - Form login + JSON login both populate `OriginSessionRegistry` cleanly (`cookie_header`, `Authorization: Bearer ...`).
   - Headless browser login captures `localStorage` + `sessionStorage` + cookies, with raw token absent from `auth_evidence`.
   - Multi-target isolation: `run_scan` with `["https://app1.lab.test:PORT/", "https://app2.lab.test:PORT/"]` sends login headers ONLY to `app1.lab.test` and ZERO auth headers to `app2.lab.test`.
   - `jwt_security` detects weak HMAC secret (`"secret"`) AND confirms `alg=none` on `/api/baskets/1` using the login-captured JWT (not unauthenticated `/`!).
   - `idor` probes `/api/baskets/1` path segment -> confirms `HIGH` (`auth_context="authenticated"`) while `orders/1` is honestly rejected (`403`).
   - `multi_account_idor` automatically uses `account_a` (`alice`) + `account_b` (`bob`), confirming cross-account access (`auth_context="cross_account"`) on `/api/baskets/1` and honest rejection (`cross_account_access_denied`) on `/api/orders/1`.
   - **Committed Redaction Audit Test (concrete assertions in `tests/test_auth_sessions_e2e.py`):**
     After running `run_scan(cfg, transport=transport)` against the live local auth fixture (exercising form cookie login, JSON JWT login, Account A + Account B logins, and an injected error observation that echoes request metadata), serialize **every** report artifact + SQLite DB and verify zero plaintext leaks using exact assertions:
     ```python
     # Write every report format + SQLite store to tmp_path
     storage = Storage(db_path, storage_directory=tmp_path)
     storage.save_report(report)
     json_path = write_json(report, tmp_path / "report.json", storage_directory=tmp_path)
     sarif_path = write_sarif(report, tmp_path / "report.sarif", storage_directory=tmp_path)
     html_path = write_html(report, tmp_path / "report.html", storage_directory=tmp_path)
     md_path = write_markdown(report, tmp_path / "report.md", storage_directory=tmp_path)
     txt_path = write_txt(report, tmp_path / "report.txt", storage_directory=tmp_path)
     pdf_path = write_pdf(report, tmp_path / "report.pdf", storage_directory=tmp_path)

     pdf_text = "\n".join(
         page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages
     )
     with sqlite3.connect(str(db_path)) as conn:
         table_names = [
             r[0]
             for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
         ]
         sqlite_row_dump = "\n".join(
             " ".join(str(cell) for cell in row)
             for t in table_names
             for row in conn.execute(f'SELECT * FROM "{t}"')
         )
     sqlite_raw_bytes_text = db_path.read_bytes().decode("latin-1", errors="ignore")

     surfaces = {
         "json": json_path.read_text(encoding="utf-8"),
         "sarif": sarif_path.read_text(encoding="utf-8"),
         "html": html_path.read_text(encoding="utf-8"),
         "markdown": md_path.read_text(encoding="utf-8"),
         "txt": txt_path.read_text(encoding="utf-8"),
         "pdf_text": pdf_text,
         "pdf_raw": pdf_path.read_bytes().decode("latin-1", errors="ignore"),
         "sqlite_rows": sqlite_row_dump,
         "sqlite_bytes": sqlite_raw_bytes_text,
     }

     sensitive_literals = [
         alice_password,
         bob_password,
         alice_jwt,
         bob_jwt,
         alice_session_cookie_val,
         bob_session_cookie_val,
     ]
     for secret in sensitive_literals:
         for surface_name, content in surfaces.items():
             assert secret not in content, f"Plaintext secret leaked in {surface_name}"
     ```
   - Out-of-scope `login_url` fails policy gate with **0 network requests** made.
   - `account_b` login failure test: misconfigure `account_b` password (`401`) against the fixture, assert `multi_account_idor` emits `status == "inconclusive"` with `reason_code == "account_b_login_failed"`, `config_summary["warnings"]` includes the failure warning, and `idor` still discovers & confirms single-account IDOR using Account A.

---

## 11. Effort Estimate & Key Risks

### Effort Estimate
| Item | Scope | Estimated Effort |
|---|---|---|
| Config (`AuthIdentityConfig`, `secondary_accounts`, `AppConfig.auth`) + validation | `config.py` + unit tests | 0.25 day |
| JSON/API + Headless storage capture + `OriginSessionRegistry` | `discovery/auth.py`, `crawler_headless.py`, `crawler.py` | 0.5 day |
| `CheckContext` / `SessionAwareTransport` + runner wiring + global redaction pass | `checks/base.py`, `runner.py`, `secrets/redact.py` | 0.5 day |
| `jwt_security` session tokens + `idor` path-ID mutation + `multi_account_idor` wiring | `jwt_security.py`, `idor.py`, `multi_account_idor.py` | 0.5 day |
| Local auth/BOLA fixture + end-to-end test suite + 4-target Docker verification | `tests/` | 0.5 day |
| **Total** | | **~2.25 days** |

### Risks & Mitigations
1. **CSRF-protected form logins (e.g. DVWA `login.php`):** DVWA requires fetching `GET /login.php` to capture initial `PHPSESSID` + hidden `user_token` before `POST /login.php`. Mitigation (committed flow): `perform_login()` executes the explicit `GET -> FormExtractor/regex -> POST` pre-fetch over `PinnedTransport` whenever `auth.csrf_field` is configured, working regardless of `crawler.headless`. If HTML markup uses non-standard JS-computed CSRF tokens, only custom JS-rendered apps with `headless: true` execute JS, whereas classic server-rendered CSRF forms work headlessly without Chromium.
2. **Session invalidation mid-scan (e.g. logout URL crawled):** Crawling `/logout` or `/rest/user/logout` invalidates session cookies/tokens. Mitigation: filter `/logout`, `/signout` paths out of authenticated crawls by default (or via `out_scope_patterns` defaults when `auth.enabled=True`), and optionally support at most 1 transparent re-login on unexpected `401` if a session drops.
3. **Secret leakage via active check echoes:** An injection probe or verbose error page reflecting request headers could echo `Authorization` or `Cookie` into `Observation.evidence`. Mitigation: enforce global `redact_line_multi` scrubbing over all `Observation` and `Finding` fields before persistence/rendering.
4. **State side effects under authenticated crawl:** Logged-in crawling on real targets can traverse profile/cart/basket mutations unless guarded. Mitigation: integrate directly with `Phase 3`'s `allow_state_changing_probes` (`default=False`) flag so active `POST`/`PUT`/`PATCH`/`DELETE` probes stay opt-in.
5. **Cross-phase dependency note:** Reaches full potential on REST APIs when combined with **Phase 3 (`EndpointSpec` + `send_probe`)**, which exposes authenticated JSON/form POST endpoints (basket, feedback, login) to `sqli`, `nosqli`, `xss`, `ssti`, and `idor`.
