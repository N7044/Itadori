# Design Document: EndpointSpec Model & Body-Aware Probing (`Phase 3`)

**Status:** Design Only (pending approval before `4a` / `4b` / `4d` implementation)  
**Dependencies:** Builds on `attack_surface.endpoints` (`src/challenger/discovery/attack.py`) and pairs with **Phase 2** ([design-auth-sessions.md](design-auth-sessions.md)) for authenticated API endpoints.  
**Target Modules:** `src/challenger/discovery/attack.py`, `src/challenger/discovery/forms.py`, `src/challenger/discovery/jsminer.py`, `src/challenger/crawler_headless.py`, `src/challenger/config.py`, `src/challenger/checks/base.py`, `src/challenger/checks/injection_common.py`, `src/challenger/runner.py`, and active check modules under `src/challenger/checks/`.

---

## 1. Goals & Problem Statement

Currently, active injection checks (`sqli`, `nosqli`, `xss`, `ssti`, `cmdi`, `lfi`, `crlf_injection`, `xpath_injection`, `idor`) almost exclusively mutate URL query parameters via `build_probe_target(ctx, param, value)` + `GET` requests (`src/challenger/checks/injection_common.py`), while `xxe` only sends a single fixed XML `POST` to `ctx.target`. Meanwhile:
- Real targets frequently expose JSON REST endpoints (`POST /api/feedback`, `POST /rest/user/login`, `PUT /api/basket/{id}`), HTML `POST` forms, multipart forms, and path-parameterized routes (`/api/orders/{id}`).
- `AttackSurface.endpoints` (`EndpointEntry` in `src/challenger/discovery/attack.py`) already collects `{url, method, params, source}` from HTML forms, `jsminer`, headless XHRs, and OpenAPI specs — **but** it does not yet preserve `content_type`, split parameters by transport location (`query` vs. `body` vs. `path`), track baseline default values for sibling required fields, or pass structured `EndpointSpec` records into `CheckContext`.
- Probing discovered `POST`/`PUT`/`PATCH`/`DELETE` endpoints blindly can create spam records or mutate state on target applications unless explicitly gated by a safety opt-in flag (`allow_state_changing_probes: bool = False`).

This design defines `EndpointSpec` atop `attack_surface.endpoints`, a unified pinned-transport `send_probe(...)` helper, the `allow_state_changing_probes` safety gate, and an explicit check migration order.

---

## 2. `EndpointSpec` Data Model (Built on `attack_surface.endpoints`)

**Single Inventory Rule:** Do **not** create a second disconnected list alongside `AttackSurface.endpoints`. Instead, evolve `EndpointEntry` / `EndpointSpec` inside `src/challenger/discovery/attack.py` as the **canonical inventory item** stored in `AttackSurface.endpoints`, preserving full backward compatibility for existing consumers and JSON report fields.

### 2.1 Data Model (`src/challenger/discovery/attack.py`)

```python
@dataclass
class EndpointSpec:
    """Structured inventory and probing specification for a discovered HTTP endpoint."""

    url: str                                 # canonical URL without query/fragment (may contain {id} templates)
    method: str = "GET"                      # normalized HTTP verb: GET | POST | PUT | PATCH | DELETE | ...
    content_type: str | None = None          # application/json | application/x-www-form-urlencoded | multipart/form-data | application/xml
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)
    path_params: list[str] = field(default_factory=list)
    body_defaults: dict[str, Any] = field(default_factory=dict)   # baseline/sibling field placeholders
    query_defaults: dict[str, str] = field(default_factory=dict)  # baseline query values captured at discovery
    source: str = "js-mining"                # form | js-mining | headless | openapi | crawler
    auth_required: bool | None = None        # hint: True if 401/403 observed unauth or OpenAPI security declared

    @property
    def params(self) -> list[str]:
        """Backward-compatible ordered union across query, body, and path params."""
        ordered: list[str] = []
        for name in (*self.query_params, *self.body_params, *self.path_params):
            if name and name not in ordered:
                ordered.append(name)
        return ordered

    def to_dict(self) -> dict[str, Any]:
        """Backward-compatible serialization preserving all existing report keys."""
        return {
            "url": self.url,
            "method": self.method,
            "params": self.params,
            "source": self.source,
            "content_type": self.content_type,
            "query_params": list(self.query_params),
            "body_params": list(self.body_params),
            "path_params": list(self.path_params),
            "auth_required": self.auth_required,
        }
```

Keep `EndpointEntry = EndpointSpec` alias in `src/challenger/discovery/attack.py` so existing imports (`from challenger.discovery.attack import EndpointEntry`) and existing `to_dict()` consumers (`url`, `method`, `params`, `source`, `AttackSurface.summary()`) continue working untouched.

### 2.2 Populating Typed Locations from Existing Discovery Sources

| Discovery Source | `method` & `content_type` | Parameter Partitioning (`query` / `body` / `path`) |
|---|---|---|
| **Query-bearing URLs (`add_url`)** | `"GET"`, `None` | URL query keys -> `query_params` + `query_defaults` |
| **HTML Forms (`add_form` in `forms.py`)** | `form.method`; `enctype` captured on `FormInfo` (`application/x-www-form-urlencoded` or `multipart/form-data`) | `GET` forms -> `query_params`; `POST`/`PUT`/`PATCH` forms -> `body_params` + `body_defaults` from `<input value="...">` / field `type` (`email` -> `"test@example.com"`, `number` -> `"1"`) |
| **JS Mining (`extract_js_endpoint_details` in `jsminer.py`)** | Extracted verb (default `"GET"`); `"application/json"` when `JSON.stringify({...})` / `axios.*` dict detected, else `"application/x-www-form-urlencoded"` for `URLSearchParams` | URL query keys -> `query_params`; `{data}` / `JSON.stringify` keys -> `body_params` |
| **Headless XHR (`_record_xhr` in `crawler_headless.py`)** | `req.method`; `req.headers.get("content-type")` (JSON / form / multipart) | URL query keys -> `query_params`; parsed JSON keys or form pairs -> `body_params` + safe sample `body_defaults` |
| **OpenAPI (`add_openapi_spec` in `attack.py`)** | Per-operation verb; preferred media key (`application/json` > `application/x-www-form-urlencoded` > `application/xml`) | `in == "query"` -> `query_params`; `in == "path"` -> `path_params`; `requestBody` / `in == "body"` -> `body_params` + schema defaults; `security` block -> `auth_required = True` |
| **Unauthenticated 401/403 crawl hint (`runner.py`)** | Existing crawled status metadata | Marks `auth_required = True` on matching `(url, method)` `EndpointSpec`s if unauth returned `401`/`403` |

### 2.3 Runner & `CheckContext` Wiring
1. **Parse OpenAPI specs *before* checks execute (`src/challenger/runner.py`):** Today line 1238 parses `openapi_docs` *after* target checks finish. Moving `add_openapi_spec(...)` right after crawling completes makes all OpenAPI `EndpointSpec`s immediately visible during active scanning.
2. **Expose on `CheckContext` (`src/challenger/checks/base.py`):**
   Add `endpoints: tuple[EndpointSpec, ...] = ()` (scoped to `ctx.target.origin` / matching `ctx.target.path` via `endpoints_for_target(ctx)`), defaulting to `()` so all direct unit-test calls `CheckContext(...)` remain 100% compatible.

---

## 3. Shared `send_probe(...)` Helper (`src/challenger/checks/injection_common.py`)

Centralize multi-location request synthesis in one helper so checks do not reimplement JSON/form/multipart/path serialization:

```python
ProbeLocation = Literal["query", "json", "form", "multipart", "path"]

def send_probe(
    ctx: CheckContext,
    endpoint: EndpointSpec,
    location: ProbeLocation,
    param: str,
    value: Any,
    *,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    raw_query: bool = False,
    unauthenticated: bool = False,
) -> NetworkResponse:
```

### Location Semantics
1. **`location == "query"`:**
   - Starts from `endpoint.query_defaults` + `ctx.target.query` pairs; sets/appends `(param, str(value))`.
   - When `raw_query=True` (needed by `crlf_injection` for `%0d%0a` payloads that must not be double-encoded), inserts `value` raw while quoting sibling pairs cleanly.
   - Uses `endpoint.method or "GET"` with `body=None`.
2. **`location == "json"`:**
   - Builds `payload_obj = _default_body_dict(endpoint)` seeded with non-null baseline values from `endpoint.body_defaults` (and `"1"` / `"test"` defaults for remaining `endpoint.body_params` so server validators on sibling fields like `email` pass!).
   - Sets `payload_obj[param] = value` (**preserves structured types** such as `{"$ne": ""}` dicts, ints, lists, or booleans when passed by `nosqli`, never coercing them via `str(value)`!).
   - Encodes deterministically with `json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")` (producing un-stringified compact JSON such as `b'{"email":{"$ne":""},"password":"test"}'`) and sets `Content-Type: application/json`.
3. **`location == "form"`:**
   - Builds `pairs = _default_body_pairs(endpoint)`, replacing/appending `(param, str(value))`.
   - Encodes `urllib.parse.urlencode(pairs).encode("utf-8")` with `Content-Type: application/x-www-form-urlencoded`.
4. **`location == "multipart"`:**
   - Builds deterministic `multipart/form-data; boundary=----itadoriProbeBoundary` body with each sibling field + `param=str(value)`.
5. **`location == "path"`:**
   - Replaces `{param}` OpenAPI template placeholder (or matched numeric segment for `idor`) in `endpoint.url`'s path, preserving `query` if present. If `param` is missing in the path template, raises `ValueError` clearly so checks skip invalid `(endpoint, "path", param)` combinations cleanly.

### Transport & Safety Guarantees Inside `send_probe`
- **Safety gate enforcement at helper boundary:** Before dispatching any request, if `endpoint.method.upper()` is a state-changing verb (`POST`, `PUT`, `PATCH`, `DELETE`) and `not ctx.config.checks.allow_state_changing_probes`, `send_probe` refuses to send and raises a deterministic `StateChangingProbeBlocked` exception (or callers filter beforehand via `endpoint_probe_allowed(endpoint, ctx.config)`).
- **Single transport path:** Always constructs a `Target` and calls `ctx.transport.request(method, target, headers=merged_headers, body=body_bytes)` — preserving DNS rebinding pinning, `scope.allowed_hosts`, TLS CA trust, per-origin `RateLimiter`, `OriginSessionRegistry` header injection (Phase 2), secret scrubbing, and `AuditLog` telemetry unchanged.
- **`target_for_probe(endpoint, ctx)` normalization:** Ensures `endpoint.url` targets stay strictly inside `ctx.target.origin` (`is_in_scope_and_same_origin` / `check_target`).

### Sibling Helper for Migrated Checks
- Add `iter_probe_points(ctx: CheckContext, config_params: list[str] | None, *, include_locations: tuple[ProbeLocation, ...])`:
  - Always yields existing `ctx.target` query params first (preserving 100% of current GET-query behavior and parameter ordering).
  - Then inspects matching `EndpointSpec`s (`ctx.endpoints`) matching `ctx.target.path` (plus discovered body-only endpoints mapped to `ctx.target`), yielding `(endpoint, location, param)` pairs filtered by `endpoint_probe_allowed(endpoint, ctx.config)`.
  - Deduplicates `(endpoint.url, endpoint.method, location, param)` and bounds total endpoint probes per check via a shared per-check cap (`max_endpoint_probes_per_target`, default e.g. `12`) to prevent request explosion on large OpenAPI specs.

---

## 4. Safety Flag: `allow_state_changing_probes` (Default `OFF`)

Probing `POST`/`PUT`/`PATCH`/`DELETE` endpoints can create database rows, trigger emails/webhooks, modify user baskets/profiles, or corrupt shared state.

### Configuration Placement (`src/challenger/config.py`)
Add to `ChecksConfig`:
```python
class ChecksConfig(StrictModel):
    allow_state_changing_probes: bool = False
    ...
```

### Exact Behavior When `allow_state_changing_probes == False` (Default)
1. **What RUNS:**
   - All **read-only / GET-equivalent probes**: `GET`, `HEAD`, and `OPTIONS` requests (`location="query"` and `location="path"`).
   - Passive discovery & `EndpointSpec` inventory (HTML forms, JS bundle `fetch`/`axios`, headless XHR interception, OpenAPI parsing — zero extra mutating probes).
   - Existing explicit non-EndpointSpec single-target legacy checks (`xxe` root XML check, `headers`, `cookies`, `cors`, `http_methods`, etc.) continue running identically when explicitly enabled so zero existing unit tests regress.
   - Explicit operator-configured authentication login (`Phase 2` `perform_login`), because login is explicitly opted into via `auth.enabled: true`.
2. **What DOES NOT RUN:**
   - Active `send_probe(...)` calls on `POST`, `PUT`, `PATCH`, or `DELETE` `EndpointSpec`s (`json`, `form`, `multipart`, or body-carrying `query`/`path` mutations) are **skipped completely** (zero network requests dispatched).
   - Runner / check layer records one non-noisy informational counter/evidence summary (`"state_changing_probes_skipped": N`) in `attack_surface_summary` / check observations so users know body-aware `POST`/`PUT` endpoints were inventoried and why active body fuzzing stayed skipped until `checks.allow_state_changing_probes: true` is opted in.

### Exact Behavior When `allow_state_changing_probes == True`
- Unlocks `POST`, `PUT`, `PATCH` `EndpointSpec` probing across `json`, `form`, `multipart`, and `path` locations via `send_probe(...)`.
- **`DELETE` safety guard:** `DELETE` endpoints remain excluded from blind injection fuzzing by default (or restricted strictly to parameterized read-equivalent negative/IDOR syntax probes only if explicitly opted in) to avoid wiping target data during a scan.

---

## 5. Check Migration Order & Compatibility Guarantees

**Backward-Compatibility Invariant:** Existing `GET`-query behavior and every existing test across all checks remain 100% intact. When `ctx.endpoints` is empty (typical unit test setup) or `allow_state_changing_probes=False`, checks run their existing query-param paths cleanly.

### Concrete Migration Order
1. **Step `4b` — Pilot Migration (commit + STOP + fixture benchmark proof):**
   - **`sqli` (`src/challenger/checks/sqli_error_based.py`):**
     - Migrate custom `parse_qsl` loop to `iter_probe_points` + `send_probe(ctx, ep, loc, param, payload)` across `query`, `form`, `json`, `multipart`.
     - Preserve single-quote error check, boolean `' AND '1'='1` vs `' AND '1'='2` confirmation (now comparing identical `location`/`method` baselines!), and timing delay probe.
     - Keep all error-signature matching and evidence redaction (`never storing raw DB traces` unchanged).
     - **Prove on local JSON+auth fixture before moving to `4c`/`4d`!**
2. **Step `4d` Batch 1 — Structured Body & Content-Type APIs:**
   - **`nosqli` (`src/challenger/checks/nosqli.py`):**
     - Add native JSON operator dict injection `{param: {"$ne": token}}` and `{param: {"$gt": ""}}` via `send_probe(..., location="json", value={"$ne": token})` on `application/json` endpoints (unlocking `/rest/user/login`-style JSON NoSQLi bypasses!), while keeping GET query `param[$ne]` behavior untouched.
   - **`xxe` (`src/challenger/checks/xxe.py`):**
     - Probe `EndpointSpec`s whose `content_type` includes `xml` (`application/xml`, `text/xml`) via `send_probe` when `allow_state_changing_probes=True`, while keeping the existing single `ctx.target` `POST` probe when `checks.xxe.enabled=True` so `test_checks_xxe.py` passes unchanged.
3. **Step `4d` Batch 2 — Core Web Injection Checks:**
   - **`xss` (`src/challenger/checks/xss_reflected.py`):** Replace local `_build_probe_target` with `send_probe` across `query`, `form`, and `json` (verifying unescaped reflection only when `Content-Type` is HTML/non-JSON-escaped or unsafe template context).
   - **`ssti` (`src/challenger/checks/ssti.py`):** `query`, `form`, `json` probe points for `{{7*7}}` / `${7*7}` mathematical evaluation.
   - **`cmdi` (`src/challenger/checks/cmdi.py`):** `query`, `form`, `json` probe points for marker/sleep injection.
   - **`lfi` (`src/challenger/checks/lfi.py`):** `query`, `form`, `json`, `path` traversal payloads.
   - **`crlf_injection` (`src/challenger/checks/crlf_injection.py`):** `query` (`raw_query=True` to preserve `%0d%0a`), `form`, `path`.
   - **`xpath_injection` (`src/challenger/checks/xpath_injection.py`):** `query`, `form`, `json` quote error + boolean pair probes.
4. **Step `4d` Batch 3 — Path & Body Object Reference:**
   - **`idor` (`src/challenger/checks/idor.py`):** Query params + numeric REST `path` segments (`/rest/basket/{id}` combined with Phase 2 auth sessions) + `json`/`form` body ID keys (`id`, `user_id`, `account_id`, `order_id`).

*(Note: `xpath_injection` is listed in Phase 3's 10-check list; it will be migrated alongside Batch 2 in `4d`.)*

---

## 6. Test Strategy (Reusable Local Fixture JSON API)

Build one shared local TLS fixture app (`tests/fixtures/vuln_api_server.py`, composable with `PKIFixture` and Phase 2's `auth_api_server.py`) serving both **deliberately vulnerable** and **safe** endpoints over realistic content types:

| Endpoint | Method & Content-Type | Vulnerable Variant Behavior | Safe Variant Behavior | Checks Exercised |
|---|---|---|---|---|
| `/api/login` | `POST application/json` | Returns weak-HMAC JWT + cookie; also exposes `/api/auth/check` vulnerable to JSON `{"$ne": ...}` bypass | `/api/safe/login` rejects non-string types (`400`) | Phase 2 auth, `nosqli`, `jwt_security` |
| `/api/search?q=` | `GET` query | SQLi error, reflected XSS, SSTI (`{{7*7}}`), LFI, CMDi, CRLF, XPath | `/api/safe/search?q=` parameterized / HTML-escaped | All GET checks (regression parity) |
| `/api/feedback` | `POST application/json` | Concats `comment` into SQLite query (triggers real SQLite error on `'`), reflects SSTI/XSS | `/api/safe/feedback` uses bound SQL `?` + returns JSON-encoded string | `sqli`, `xss`, `ssti`, `cmdi`, `xpath_injection` + `allow_state_changing_probes` gate |
| `/api/contact` | `POST application/x-www-form-urlencoded` | Form SQLi on `message` & LFI on `template` | `/api/safe/contact` validates fields safely | `sqli`, `lfi`, `crlf_injection` (`form`) |
| `/api/xml/parse` | `POST application/xml` | Resolves `file:///etc/passwd` entity marker | `/api/safe/xml/parse` disables external entities | `xxe` |
| `/api/basket/{id}` | `GET` / `PUT application/json` | Requires auth (`401` anon); exposes neighbor `{id}` to Alice and Bob | `/api/orders/{id}` enforces owner check (`403`) | `idor` (path + JSON body), `multi_account_idor` |

### Key Required Test Assertions (`4a`, `4b`, `4d`)
1. **`EndpointSpec` & Discovery (`4a`):** Verify HTML forms, `jsminer`, headless XHR, and OpenAPI specs populate `query_params`, `body_params`, `path_params`, `content_type`, and `body_defaults` without duplicating `AttackSurface.endpoints` or breaking existing `report["attack_surface"]` schema.
2. **Safety Gate (`4a`, `4b`):** With `allow_state_changing_probes=False` (default), assert `send_probe` dispatches **0** `POST`/`PUT`/`PATCH`/`DELETE` requests against `/api/feedback`, `/api/contact`, and `/api/auth/check`, while `/api/search?q=` GET probes still fire and confirm vulnerabilities.
3. **True Positive + False Positive Control (`4b` + `4d`):** With `allow_state_changing_probes=True`, every migrated check confirms its vulnerability on the corresponding `/api/*` endpoint (`confirmed`) AND produces **0** `confirmed` findings (`rejected`) on every `/api/safe/*` endpoint!
4. **Scope Invariant:** Any `EndpointSpec` pointing outside `config.scope.allowed_hosts` is blocked by `PinnedTransport` (`PolicyError`) with 0 network packets emitted.
5. **Pilot Gate (`4b`):** After migrating `sqli` alone, prove SQLi confirmation on BOTH `POST application/json` (`/api/feedback`) and `POST application/x-www-form-urlencoded` (`/api/contact`) with the local auth fixture AND run the full backend test suite cleanly before touching Phase 2 auth or Batch `4d`.
6. **Raw Wire-Bytes `nosqli` `$ne` Test Case (`tests/test_endpointspec_probe.py` in Step `4a`):**
   Captures raw request bytes directly off the wire / TLS handler and asserts literal un-stringified JSON object serialization:
   ```python
   def test_send_probe_nosqli_ne_operator_raw_wire_json_bytes():
       captured: list[tuple[str, str, dict[str, str], bytes]] = []
       # ... server handler records raw request bytes (rfile.read(Content-Length)) into captured
       endpoint = EndpointSpec(
           url=f"https://lab.test:{srv.port}/api/auth/check",
           method="POST",
           content_type="application/json",
           body_params=["email", "password"],
           body_defaults={"email": "user@lab.test", "password": "test"},
           source="js-mining",
       )
       resp = send_probe(ctx, endpoint, "json", "email", {"$ne": ""})

       assert resp.status_code == 200
       method, path, req_headers, raw_body = captured[-1]
       assert method == "POST"
       assert path == "/api/auth/check"
       assert req_headers.get("content-type") == "application/json"
       # Verify exact raw serialized JSON bytes on the wire (NOT stringified)
       assert isinstance(raw_body, bytes)
       assert b'"$ne":""' in raw_body
       assert b'\\"$ne\\"' not in raw_body
       assert raw_body == b'{"email":{"$ne":""},"password":"test"}'
       decoded = json.loads(raw_body.decode("utf-8"))
       assert isinstance(decoded["email"], dict)
       assert decoded["email"] == {"$ne": ""}
   ```

---

## 7. Effort Estimate, Risks & Explicit Phase 2 Dependency

### Explicit Phase 2 Dependency
**Critical architectural dependency:** Body-aware probing (`Phase 3`) depends directly on **Phase 2 (`docs/design-auth-sessions.md`)** for every endpoint behind authentication (e.g. `POST /api/feedback`, `PUT /api/basket/{id}`, authenticated checkout/profile forms). Without Phase 2's `OriginSessionRegistry` and `CheckContext` session wiring, authenticated `POST`/`PUT` endpoints reject probes at auth middleware (`401`/`403`) before input ever reaches SQL, NoSQL, SSTI, or IDOR handlers. Conversely, unauthenticated endpoints (`GET /api/search`, `POST /api/auth/check`, `POST /api/contact`) work immediately once `4a` + `4b` land.

### Effort Estimate
| Step | Scope | Estimated Effort |
|---|---|---|
| `4a` | `EndpointSpec` model, `forms`/`jsminer`/OpenAPI enrichment, `runner.py` OpenAPI ordering, `send_probe` + `allow_state_changing_probes` + fixture API | ~0.75 day |
| `4b` | `sqli` migration + `allow_state_changing_probes` + auth/JSON fixture proof + **STOP** | ~0.5 day |
| `4d` | Remaining 9 checks (`nosqli`, `xxe`, `xss`, `ssti`, `cmdi`, `lfi`, `crlf_injection`, `xpath_injection`, `idor`) + cross-check test matrix | ~1.5 days |
| **Total (Phase 3 code)** | | **~2.75 days** *(plus ~2.25 days for Phase 2 `4c`/`4e`)* |

### Risks & Mitigations
1. **Request budget explosion on API-heavy SPAs:** An OpenAPI spec with 50 operations x 5 body params x 8 active checks can generate thousands of requests. **Mitigation:** Bound `max_endpoint_probes_per_target` cleanly, map `EndpointSpec`s strictly to their matching `ctx.target` route rather than re-probing every global OpenAPI route from every crawled URL, and deduplicate `(url, method, location, param)` per scan!
2. **Accidental XSS / SSTI false positives on JSON echo APIs:** Many JSON endpoints echo invalid JSON input back verbatim inside `application/json` `400` responses (`Content-Type: application/json`), which cannot execute `<script>` XSS in browsers. **Mitigation:** `xss_reflected.py` (`4d`) keeps checking `Content-Type` HTML-renderability rules before confirming reflected XSS on JSON bodies!
3. **Mutating target state when `allow_state_changing_probes=True`:** Repeated `POST` probes may trigger rate limits or fill local test DBs. **Mitigation:** Keep `allow_state_changing_probes=False` by default, skip `DELETE` verbs, and test idempotent safe error syntax probes before timing probes.
4. **Maintaining GET-query parity:** Modifying `build_probe_target` / `injection_common.py` carelessly could alter URL encoding (especially `crlf_injection` `%0d%0a` or empty `?q=` values). **Mitigation:** Keep `build_probe_target` intact, add `send_probe` alongside it, support `raw_query=True`, and keep the full test suite (`1346+` tests) green at every single commit.
