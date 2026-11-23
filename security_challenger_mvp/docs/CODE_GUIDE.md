# Security Assessment Challenger: Plain-English Codebase Guide

Welcome! This guide explains how the **Security Assessment Challenger** codebase works from the ground up.

You do not need to be a software engineer to understand this document. Every technical term is explained with everyday analogies, every file is covered step-by-step, and all explanations come directly from the real Python code in this project.

---

## Table of Contents

1. [The Big Picture](#1-the-big-picture)
2. [Folder and File Map](#2-folder-and-file-map)
3. [One File at a Time (Execution Order)](#3-one-file-at-a-time-execution-order)
   - [cli.py](#1-srcchallengerclipy)
   - [config.py](#2-srcchallengerconfigpy)
   - [runner.py](#3-srcchallengerrunnerpy)
   - [net/policy.py](#4-srcchallengernetpolicypy)
   - [net/resolver.py](#5-srcchallengernetresolverpy)
   - [net/ratelimit.py](#6-srcchallengernetratelimitpy)
   - [net/transport.py](#7-srcchallengernettransportpy)
   - [audit.py](#8-srcchallengerauditpy)
   - [checks/base.py](#9-srcchallengerchecksbasepy)
   - [checks/headers.py](#10-srcchallengerchecksheaderspy)
   - [checks/cookies.py](#11-srcchallengercheckscookiespy)
   - [checks/cors.py](#12-srcchallengercheckscorspy)
   - [checks/tls_cert.py](#13-srcchallengercheckstls_certpy)
   - [models.py](#14-srcchallengermodelspy)
   - [report.py](#15-srcchallengerreportpy)
   - [exitcodes.py](#16-srcchallengerexitcodespy)
4. [Follow One Request End to End](#4-follow-one-request-end-to-end)
5. [The 8 Key Safety Ideas](#5-the-8-key-safety-ideas)
6. [How the Tests Work](#6-how-the-tests-work)
7. [Glossary](#7-glossary)
8. [Honest Gaps and Known Limitations](#8-honest-gaps-and-known-limitations)
9. ["Try It Yourself" Hands-On Exercises](#9-try-it-yourself-hands-on-exercises)

---

## 1. The Big Picture

### What the Tool Does in 5 Sentences

1. **Security Assessment Challenger** is an automated auditing tool that inspects websites to ensure they follow baseline internet defense standards.
2. Unlike aggressive vulnerability scanners that attack a site, this tool is purely defensive: it acts like a cautious, well-behaved web browser that checks if standard safety features are turned on.
3. It checks whether web servers deliver recommended security shield headers (such as `Content-Security-Policy` and `Strict-Transport-Security`) to protect visitors from malicious browser scripts.
4. It inspects login and session cookies to verify they have safety tags (`Secure`, `HttpOnly`, `SameSite`) while deliberately ignoring and never saving secret passwords or token values.
5. It verifies that the server's digital identity passport (its TLS certificate) is authentic and unexpired, tests cross-origin sharing (CORS) rules, and writes an honest, tamper-resistant JSON report.

### Visual Workflow Diagram

```text
[User Terminal]
       |
       |  python -m challenger scan config.yaml
       v
[src/challenger/cli.py] ------------> [src/challenger/config.py]
  Receives command line args            Loads YAML, checks rules,
  Controls process exit codes           validates allowed hostnames
       |
       v
[src/challenger/runner.py]
  Checks Gate 1 Authorization: acknowledged == True?
  Coordinates the entire scan loop
       |
       +-----------------------------------------------------------+
       | For each target URL:                                      |
       v                                                           |
[src/challenger/net/transport.py (PinnedTransport)]                |
  1. Policy Check    --> [src/challenger/net/policy.py]            |
  2. DNS Lookup      --> [src/challenger/net/resolver.py]          |
  3. Safe IP Pinning --> [src/challenger/net/policy.py]            |
  4. Speed Limiter   --> [src/challenger/net/ratelimit.py]         |
  5. Raw TLS Connect --> Connects directly to pinned IP            |
  6. Safe Audit Log  --> [src/challenger/audit.py]                 |
  7. HTTP/1.1 Parser --> Reads headers & body safely               |
       |                                                           |
       v (Response passes to Check Suite)                          |
  [src/challenger/checks/base.py] (Context & Protocol)             |
  +-- [checks/headers.py]   -> Checks 5 security headers           |
  +-- [checks/cookies.py]   -> Checks cookie flags (no values!)    |
  +-- [checks/cors.py]      -> Checks simple-request reflection    |
  +-- [checks/tls_cert.py]  -> Evaluates cert validity & dates     |
       |                                                           |
       +-----------------------------------------------------------+
       |
       v
[src/challenger/models.py]
  Validates observations and candidate-to-confirmed findings
       |
       v
[src/challenger/report.py]
  Generates ScanReport, writes JSON inside safe directory
       |
       v
[src/challenger/exitcodes.py]
  Calculates exit code (0 = clean, 1 = findings, 2 = bad config, etc.)
       |
       v
[Terminal Output]
  Prints human-readable summary table and exits
```

---

## 2. Folder and File Map

The codebase is organized into two main folders: `src/` (production code) and `tests/` (automated verification tests).

### Source Files (`src/`)

| File Path | One-Line Job | Which Files It Uses | Who Uses It |
| :--- | :--- | :--- | :--- |
| `src/challenger/__init__.py` | Marks package root and defines package version string (`0.1.0`). | None | Python package system |
| `src/challenger/__main__.py` | Allows running the package via `python -m challenger`. | `cli.py` | Command line user |
| `src/challenger/cli.py` | Command-line interface built with Typer; parses CLI flags, displays console summaries. | `config.py`, `runner.py`, `report.py`, `exitcodes.py`, `net/transport.py`, `net/resolver.py` | `__main__.py`, end user |
| `src/challenger/config.py` | Defines Pydantic configuration schemas and loads `config.yaml` with strict validation. | None | `cli.py`, `runner.py`, `net/policy.py`, `net/transport.py` |
| `src/challenger/runner.py` | The scan engine; enforces authorization, issues network requests, and coordinates checks. | `config.py`, `net/transport.py`, `net/policy.py`, `checks/*`, `models.py`, `report.py`, `exitcodes.py` | `cli.py` |
| `src/challenger/audit.py` | In-memory append-only log storing strictly allowlisted telemetry (no sensitive data). | None | `net/transport.py`, `runner.py` |
| `src/challenger/models.py` | Data structures for `Observation` and `Finding` with strict status transition rules. | None | `checks/*`, `runner.py`, `report.py`, `exitcodes.py` |
| `src/challenger/report.py` | Formats the final `ScanReport` and saves it to disk while blocking directory escape tricks. | `config.py`, `models.py`, `audit.py` | `cli.py`, `runner.py` |
| `src/challenger/exitcodes.py` | Calculates process exit codes (0 to 5) using strict priority rules. | `config.py`, `models.py`, `report.py` | `cli.py`, `runner.py` |
| `src/challenger/net/__init__.py` | Package marker for network transport and safety modules. | None | Python package system |
| `src/challenger/net/resolver.py` | Resolves domain names to IP addresses; isolates `socket.getaddrinfo`. | None | `net/transport.py`, `cli.py`, tests |
| `src/challenger/net/policy.py` | Firewall rules: verifies allowed hostnames, allowed ports, and rejects internal/private IPs. | `config.py` | `net/transport.py`, `runner.py` |
| `src/challenger/net/ratelimit.py` | Token-bucket speed governor that prevents flooding servers with requests. | None | `net/transport.py`, `checks/cors.py` |
| `src/challenger/net/transport.py` | Custom HTTPS transport enforcing DNS pinning, TLS verification, and response parsing. | `audit.py`, `config.py`, `net/policy.py`, `net/ratelimit.py`, `net/resolver.py` | `runner.py`, `cli.py`, `checks/*` |
| `src/challenger/checks/__init__.py` | Package marker for security check modules. | None | Python package system |
| `src/challenger/checks/base.py` | Defines `CheckContext`, `CheckResult`, `TransportProtocol`, and `Check` protocol. | `config.py`, `models.py`, `net/transport.py` | `runner.py`, `checks/*` |
| `src/challenger/checks/headers.py` | Evaluates 5 baseline security headers (CSP, HSTS, X-Content-Type-Options, Frame, Referrer). | `checks/base.py`, `models.py` | `runner.py` |
| `src/challenger/checks/cookies.py` | Inspects `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`); discards cookie values completely. | `checks/base.py`, `models.py` | `runner.py` |
| `src/challenger/checks/cors.py` | Tests simple-request CORS origin reflection using test markers (`evil.invalid`, `null`). | `checks/base.py`, `models.py`, `net/ratelimit.py`, `net/transport.py` | `runner.py` |
| `src/challenger/checks/tls_cert.py` | Evaluates TLS certificate causes (expired, wrong host, self-signed, unknown CA) without assumptions. | `checks/base.py`, `models.py`, `net/transport.py` | `runner.py` |

### Test Files (`tests/`)

| File Path | One-Line Job | Which Files It Uses | Who Uses It |
| :--- | :--- | :--- | :--- |
| `tests/__init__.py` | Package marker for tests. | None | Pytest |
| `tests/fixtures/__init__.py` | Package marker for test fixtures. | None | Pytest |
| `tests/fixtures/tls_server.py` | In-memory Certificate Authority (CA) and multi-threaded local TLS test server. | Cryptography library | Test suites |
| `tests/test_pinned_connect.py` | Proves DNS pinning, rate limiting, header/body truncation, and audit logging. | `net/transport.py`, `fixtures/tls_server.py` | Pytest |
| `tests/test_policy.py` | Proves scope checking, loopback blocking, cloud metadata blocking, and IPv6 normalization. | `net/policy.py`, `config.py` | Pytest |
| `tests/test_models.py` | Proves Pydantic schemas, severity constraints, and invalid status transition blocking. | `models.py` | Pytest |
| `tests/test_report.py` | Proves JSON report generation and directory traversal attack rejection. | `report.py` | Pytest |
| `tests/test_exitcodes.py` | Proves process exit code precedence rules ($3 > 2 > 4 > 5 > 1 > 0$). | `exitcodes.py`, `models.py`, `report.py` | Pytest |
| `tests/test_runner.py` | Proves end-to-end scanning, Gate 1 auth, network failure recovery, and zero cookie leakage. | `runner.py`, `fixtures/tls_server.py` | Pytest |
| `tests/test_checks_headers.py` | Tests all 5 security header rules, accepted absent exceptions, and duplicate conflicts. | `checks/headers.py` | Pytest |
| `tests/test_checks_cookies.py` | Tests cookie flag inspection, session naming severity heuristics, and value omission. | `checks/cookies.py` | Pytest |
| `tests/test_checks_cors.py` | Tests CORS two-marker reflection matrix, null-origin independence, and rate limit errors. | `checks/cors.py`, `fixtures/tls_server.py` | Pytest |
| `tests/test_checks_tls.py` | Tests TLS certificate cause mapping against real fixture certificates (valid, expired, self-signed). | `checks/tls_cert.py`, `fixtures/tls_server.py` | Pytest |
| `tests/test_cli.py` | Tests command line invocation, invalid YAML exit codes, unacknowledged auth, and scan summary. | `cli.py`, `fixtures/tls_server.py` | Pytest |
| `tests/test_transport_hygiene.py` | AST code inspection proving no forbidden raw socket calls exist outside `resolver.py`. | Python AST module | Pytest |

---

## 3. One File at a Time (Execution Order)

Let's walk through every file in the exact order code runs during a scan.

---

### 1. `src/challenger/cli.py`

- **Purpose in one sentence:** Provides the command-line interface that starts the scan, coordinates loading and running, and prints the summary.
- **Main Classes & Functions:**
  - `app`: A Typer CLI application instance that registers commands.
  - `scan(config_path, output_dir, format)`: The main entry function.
    - *Input:* Path to `config.yaml`, optional output directory, and format.
    - *Output:* Prints a console summary table and terminates Python with an explicit exit code (`sys.exit(code)`).
- **Key Code Idea:**
  ```python
  # cli.py lines 34-40
  try:
      config = load_config(config_path)
  except Exception as exc:
      typer.echo(f"Configuration error: {exc}", err=True)
      sys.exit(EXIT_INVALID_CONFIG)
  ```
  *Explanation:* Before doing anything else, the CLI attempts to load and validate the configuration file. If the file is missing or invalid, it immediately halts and exits with code `2` rather than crashing with an unhandled Python traceback.
- **What could go wrong here:** The user forgets to set `authorization.acknowledged: true`. The CLI catches `AuthorizationError`, displays an explanation, and cleanly exits with code `3`.
- **Why it is written this way:** Clean process separation. Automated CI/CD pipelines rely on reliable exit codes ($0, 1, 2, 3, 5$) to decide whether a build passed or failed.

---

### 2. `src/challenger/config.py`

- **Purpose in one sentence:** Defines strict data blueprints for the scanner configuration and validates `config.yaml` when loaded.
- **Main Classes & Functions:**
  - `StrictModel`: A base class using Pydantic that forbids unknown or misspelled configuration settings (`extra="forbid"`).
  - `AppConfig`: The root configuration schema containing `authorization`, `scope`, `lab`, `limits`, `checks`, `storage`, `reporting`, and `targets`.
  - `load_config(path)`: Reads YAML text from disk and parses it into a validated `AppConfig` object.
  - `normalize_hostname(hostname)`: Converts hostnames to lowercase and removes trailing dots (e.g., `"Example.COM."` becomes `"example.com"`).
- **Key Code Idea:**
  ```python
  # config.py lines 162-171
  @model_validator(mode="after")
  def validate_targets_against_scope(self) -> "AppConfig":
      for raw_url in self.targets:
          parsed = urllib.parse.urlsplit(raw_url)
          if parsed.scheme != "https":
              raise ValueError(f"Target '{raw_url}' invalid: must use 'https' scheme")
          if parsed.username or parsed.password:
              raise ValueError(f"Target '{raw_url}' invalid: userinfo is forbidden")
  ```
  *Explanation:* Every target URL must use `https://`. Embedding credentials like `https://user:pass@host/` is strictly forbidden to prevent accidental credential leakage in logs or URLs.
- **What could go wrong here:** A user misspells a configuration field (e.g., `ack: true` instead of `acknowledged: true`). Because `StrictModel` forbids extra fields, Pydantic immediately rejects the file with an exact error message.
- **Why it is written this way:** In security tools, typos in configuration (like misspelling an allowed domain) could cause dangerous scanning of unauthorized servers. Failing fast prevents accidental scans.

---

### 3. `src/challenger/runner.py`

- **Purpose in one sentence:** The primary engine that checks authorization, sends network requests, and executes security checks against each target.
- **Main Classes & Functions:**
  - `run_scan(config, transport, clock, run_id)`:
    - *Input:* Validated `AppConfig` and an initialized `PinnedTransport`.
    - *Output:* A completed `ScanReport` containing observations, findings, and audit telemetry.
- **Key Code Idea:**
  ```python
  # runner.py lines 26-29
  if not config.authorization.acknowledged:
      raise AuthorizationError(
          "Scan authorization not acknowledged. Set authorization.acknowledged=true to confirm authorization."
      )
  ```
  *Explanation:* Gate 1 Authorization check. If the user has not explicitly acknowledged permission to assess the target, execution immediately stops before a single network packet or DNS query can be sent.
- **What could go wrong here:** A target server has an expired or broken TLS certificate, causing the main GET request to fail. Instead of aborting the target entirely, `runner.py` catches the error, marks HTTP checks (`headers`, `cookies`, `cors`) as `request_failed`, but **still runs the TLS certificate check** so the user receives a clear report explaining *why* the connection failed.
- **Why it is written this way:** Resilience and completeness. A broken certificate is a finding that should be reported, not a silent crash.

---

### 4. `src/challenger/net/policy.py`

- **Purpose in one sentence:** The safety guardrail engine that verifies destinations are public, authorized, and safe before any socket is opened.
- **Main Classes & Functions:**
  - `check_target(target, config)`: Confirms the target's hostname is in `scope.allowed_hosts` and the port is allowed. Rejects raw IP addresses (unless in lab mode) and IPv6 zone identifiers.
  - `validate_destination(ip_str, lab)`: Uses Python's `ipaddress` module to ensure the destination IP address is a globally routable public address (`is_global`). Blocks private networks, loopback addresses (`127.0.0.1`), and cloud metadata services (`169.254.169.254`).
  - `select_pinned_ip(hostname, answers, lab)`: Inspects every IP address returned by DNS. If even one address is illegal, the entire host is rejected.
- **Key Code Idea:**
  ```python
  # policy.py lines 62-65
  # Explicitly reject cloud metadata addresses even in lab mode
  if ip_obj in CLOUD_METADATA_IPS:
      raise PolicyError(f"IP {ip_str} is cloud metadata service (forbidden)", reason="metadata_forbidden")
  ```
  *Explanation:* Cloud providers (AWS, GCP, Azure) maintain internal metadata servers at `169.254.169.254`. An attacker who tricks a scanner into connecting there could steal server credentials. This rule permanently bans that address, even when testing in lab mode.
- **What could go wrong here:** An attacker attempts an SSRF (Server-Side Request Forgery) trick by pointing a public domain to `127.0.0.1` or `::ffff:127.0.0.1`. `validate_destination` unpacks the IPv4-mapped address and rejects it.
- **Why it is written this way:** Defense-in-depth against SSRF. Scanners must never be tricked into scanning internal private infrastructure.

---

### 5. `src/challenger/net/resolver.py`

- **Purpose in one sentence:** The isolated DNS lookup module; the only file in `src/` permitted to call `socket.getaddrinfo`.
- **Main Classes & Functions:**
  - `Resolver` (Protocol): An abstract interface requiring a `resolve(hostname, port) -> list[str]` method.
  - `SystemResolver`: Real implementation that queries system DNS servers and returns a list of unique IP address strings.
  - `FakeResolver`: Test fixture that returns predefined IP answers without touching the internet and counts lookup calls.
- **Key Code Idea:**
  ```python
  # resolver.py lines 27-32
  res = socket.getaddrinfo(hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
  answers = []
  for item in res:
      ip = item[4][0]
      if ip not in answers:
          answers.append(ip)
  ```
  *Explanation:* Queries both IPv4 and IPv6 addresses for the hostname, deduplicating them while preserving order.
- **What could go wrong here:** System DNS is slow or unreachable. `socket.getaddrinfo` raises `socket.gaierror`, which the transport catches and translates into a clear network error.
- **Why it is written this way:** By isolating all DNS calls into this single small class, automated tests can easily inject `FakeResolver`, guaranteeing that tests never make unexpected DNS queries to the outside world.

---

### 6. `src/challenger/net/ratelimit.py`

- **Purpose in one sentence:** Enforces a speed limit on outgoing requests so the scanner never overwhelms or crashes target servers.
- **Main Classes & Functions:**
  - `Bucket`: A token container that refills at a fixed rate per second up to a maximum capacity (the "burst" allowance).
  - `TokenBucketRateLimiter`: Manages individual buckets keyed by endpoint `(scheme, hostname, port)`.
    - `acquire(key, timeout)`: Requests 1 token. If none are available, it sleeps until a token refills. If the required sleep exceeds the timeout, it raises `RateLimitExceeded`.
- **Key Code Idea:**
  ```python
  # ratelimit.py lines 23-26
  def refill(self, now: float) -> None:
      if now > self.last_update:
          elapsed = now - self.last_update
          self.tokens = min(self.capacity, self.tokens + (elapsed * self.rate))
          self.last_update = now
  ```
  *Explanation:* Everyday analogy: Think of an arcade token dispenser that drops 2 tokens every second into a bowl that holds up to 3 tokens. You take a token to send a request. If the bowl is empty, you must wait for the next token to drop.
- **What could go wrong here:** A slow scan attempts to fire 5 requests at once. The first 3 requests consume available burst tokens immediately; requests 4 and 5 pause for 0.5 seconds each, smoothly spacing out network traffic.
- **Why it is written this way:** Good internet citizenship. Security scanners must never accidentally perform a Denial-of-Service (DoS) on the systems they assess.

---

### 7. `src/challenger/net/transport.py`

- **Purpose in one sentence:** The custom HTTPS client that enforces DNS pinning, custom HTTP parsing, response truncation limits, and two-stage TLS inspection.
- **Main Classes & Functions:**
  - `Target`: Immutable dataclass describing `(scheme, hostname, port, path, query)`.
  - `NetworkResponse`: Immutable response storing `status_code`, raw `headers`, `body` bytes, `final_url`, and `body_truncated`. Includes a case-insensitive `get_all(name)` method.
  - `TLSInspection`: Dataclass holding certificate metadata (`cause`, `trust_source`, `not_before`, `not_after`, `fingerprint`).
  - `PinnedTransport`: The transport engine.
    - `request(method, target, headers, body)`: Sends an HTTP request.
    - `inspect_tls(target)`: Performs two-stage TLS handshake inspection.
- **Key Code Idea (DNS Pinning):**
  ```python
  # transport.py lines 118-137
  # 1. Resolve exactly once
  answers = self.resolver.resolve(target.hostname, target.port)
  # 2. Select and validate pinned IP
  pinned_ip = select_pinned_ip(target.hostname, answers, lab=self.config.lab)
  # 3. Connect raw socket to that EXACT IP
  sock.connect((pinned_ip, target.port))
  # 4. Wrap with TLS while asserting the expected hostname
  ssock = ctx.wrap_socket(sock, server_hostname=target.hostname)
  ```
  *Explanation:* DNS Pinning prevents DNS Rebinding attacks. In standard HTTP libraries, DNS resolution happens automatically under the hood, meaning the IP could change between policy check time and connection time. Here, we resolve once, validate the IP, connect the socket directly to that raw IP, and verify the TLS certificate matches the domain name.
- **What could go wrong here:** A server sends a 500-megabyte file to exhaust scanner memory. The transport's custom parser caps headers at 64 KB and response bodies at 1 MB (`limits.max_response_bytes`), setting `body_truncated = True` and closing the connection.
- **Why it is written this way:** Standard HTTP clients (like `urllib` or default `requests`) do not allow granular socket-level IP pinning paired with SNI hostname verification. Writing a custom transport provides total control over security invariants.

---

### 8. `src/challenger/audit.py`

- **Purpose in one sentence:** Maintains an immutable, append-only log of request telemetry with a strict allowlist of safe fields.
- **Main Classes & Functions:**
  - `AuditEvent`: A frozen dataclass with strictly 8 fields: `timestamp`, `event_type`, `hostname`, `port`, `pinned_ip`, `decision`, `reason_code`, `status_code`.
  - `AuditLog`: An append-only list with a `record(...)` method.
- **Key Code Idea:**
  ```python
  # audit.py lines 6-12
  @dataclass(frozen=True)
  class AuditEvent:
      """SECURITY INVARIANT:
      This dataclass must NEVER include headers, bodies, cookies, or arbitrary query payloads.
      Only these 8 predefined fields are allowed.
      """
  ```
  *Explanation:* The audit event structure intentionally lacks fields for headers or cookies. It is structurally impossible to log sensitive data into the audit trail.
- **What could go wrong here:** A server sets a sensitive session token in a header. Because `AuditEvent` does not possess a header field, the token cannot be logged.
- **Why it is written this way:** Audit logs are often exported or shared. Excluding sensitive data by design prevents credential spills.

---

### 9. `src/challenger/checks/base.py`

- **Purpose in one sentence:** Defines the shared data structures and protocol interface that all security check modules implement.
- **Main Classes & Functions:**
  - `TransportProtocol`: A typing protocol defining `request()` and `inspect_tls()`.
  - `CheckContext`: An immutable container passed into checks containing `run_id`, `target`, `response`, `config`, `transport`, and a timestamp clock.
  - `CheckResult`: Container holding `observations` and `findings`.
  - `Check` (Protocol): Interface requiring `name: str`, `required: bool`, and `run(ctx) -> CheckResult`.
  - `make_error_finding(ctx, check_name, reason_code, message)`: Helper that generates standardized error findings.
- **Key Code Idea:**
  ```python
  # checks/base.py lines 30-35
  class Check(Protocol):
      name: str
      required: bool

      def run(self, ctx: CheckContext) -> CheckResult:
          ...
  ```
  *Explanation:* Defines a pluggable check interface. Every check takes a context and returns a result. Checks never open their own network sockets; they interact solely through the provided context and transport.
- **What could go wrong here:** An unhandled exception occurs inside a check. The runner catches it at the boundary and uses `make_error_finding` to record a structured error instead of crashing.
- **Why it is written this way:** Consistency. Standardizing check inputs and outputs keeps check logic decoupled from the network transport.

---

### 10. `src/challenger/checks/headers.py`

- **Purpose in one sentence:** Assesses response headers against 5 baseline defensive security recommendations.
- **Main Classes & Functions:**
  - `HeadersCheck`: Evaluates:
    1. `Content-Security-Policy`: Must be present (restricts unauthorized scripts and media).
    2. `Strict-Transport-Security` (HSTS): Must be present with `max-age` $\ge 15,552,000$ seconds (180 days).
    3. `X-Content-Type-Options`: Must equal `nosniff` (prevents MIME-type confusion attacks).
    4. Frame Protection: Must have CSP `frame-ancestors` OR `X-Frame-Options` set to `DENY` or `SAMEORIGIN` (prevents clickjacking).
    5. `Referrer-Policy`: Must be present (guards sensitive URL query parameters from leaking to third parties).
- **Key Code Idea:**
  ```python
  # checks/headers.py lines 71-79
  if csp_count == 0:
      if "content-security-policy" in accepted_absent:
          result.findings.append(cand_csp.transition(
              FindingStatus.rejected,
              rationale="Configuration finding: CSP is absent but listed as accepted absent",
              reason_code="configured_exception",
          ))
  ```
  *Explanation:* If a site owner intentionally omits a header and declares it in `checks.headers.accepted_absent`, the scanner honors the exception and marks the finding `rejected` rather than flagging an alert.
- **What could go wrong here:** A server returns contradictory duplicate headers (e.g., one `X-Frame-Options: DENY` and one `X-Frame-Options: ALLOWALL`). The check detects conflicting values and records status `inconclusive` with reason code `conflicting_duplicates`.
- **Why it is written this way:** Honest assessment. Absence of a header is reported as a "configuration finding", never an "exploitable vulnerability".

---

### 11. `src/challenger/checks/cookies.py`

- **Purpose in one sentence:** Audits `Set-Cookie` headers for security flags while strictly discarding all cookie values.
- **Main Classes & Functions:**
  - `CookiesCheck`: Parses every `Set-Cookie` header.
    - Inspects `Secure` (cookie only sent over encrypted HTTPS).
    - Inspects `HttpOnly` (cookie inaccessible to JavaScript `document.cookie`).
    - Inspects `SameSite` (`Strict` or `Lax` to defend against Cross-Site Request Forgery).
    - Uses heuristic name detection (`session`, `token`, `auth`, `jwt`) to assign higher severity (`Medium`) to insecure session cookies compared to preference cookies (`Low`).
- **Key Code Idea:**
  ```python
  # checks/cookies.py lines 39-44
  name = cookie_parts[0].strip()
  # CRITICAL INVARIANT: The cookie value after the '=' is deliberately
  # never parsed, stored, or recorded anywhere.
  ```
  *Explanation:* The code extracts only the cookie name. Everything after the first `=` (the actual session secret) is dropped.
- **What could go wrong here:** A malformed cookie string lacks an equals sign (e.g., `Set-Cookie: broken_cookie`). The check records status `inconclusive` with reason code `unparseable_cookie`.
- **Why it is written this way:** Privacy and security hygiene. Scanners should never store session credentials in audit reports.

---

### 12. `src/challenger/checks/cors.py`

- **Purpose in one sentence:** Evaluates Cross-Origin Resource Sharing (CORS) simple-request behavior by sending test marker origins.
- **Main Classes & Functions:**
  - `CorsCheck`: Sends 3 probe GET requests:
    - Marker A: `Origin: https://evil.invalid`
    - Marker B: `Origin: https://attacker.invalid`
    - Marker C: `Origin: null`
    - Evaluates whether the server blindly reflects the requested origin in `Access-Control-Allow-Origin` (ACAO) and whether it enables credentials with `Access-Control-Allow-Credentials: true` (ACAC).
- **Key Code Idea:**
  ```python
  # checks/cors.py lines 177-184
  if p_a.is_reflected and p_b.is_reflected:
      if p_a.acac_bool and p_b.acac_bool:
          resolved_ab = cand_ab.transition(
              FindingStatus.confirmed,
              severity=Severity.high,
              reason_code="reflected_with_credentials",
              rationale="Both marker origins were reflected with Access-Control-Allow-Credentials: true...",
          )
  ```
  *Explanation:* If a server echoes back both attacker domains AND allows credentials, any third-party malicious website could read private authenticated user data. The scanner flags this as `High` severity.
- **What could go wrong here:** The server returns `ACAO: *` with `ACAC: true`. Web browsers explicitly reject this combination. The scanner notes this in an observation (`wildcard_with_credentials_invalid`) and does not claim browser exploitability.
- **Why it is written this way:** Simple-request testing only. It explicitly disclaims preflight (`OPTIONS`) coverage in its findings and reports.

---

### 13. `src/challenger/checks/tls_cert.py`

- **Purpose in one sentence:** Evaluates server TLS certificate validity and expiration dates once per unique endpoint origin.
- **Main Classes & Functions:**
  - `TLSCertCheck`: Calls `ctx.transport.inspect_tls()` and translates verification causes into findings:
    - `ok` $\to$ `rejected` (valid certificate).
    - `expired` $\to$ `confirmed` (Medium severity).
    - `hostname_mismatch` $\to$ `confirmed` (High severity).
    - `self_signed` $\to$ `confirmed` (Medium severity).
    - `unknown_issuer` $\to$ `confirmed` (Medium severity).
    - `not_yet_valid` $\to$ `confirmed` (Medium severity).
    - `untrusted_chain_cause_unknown` $\to$ `confirmed` (Medium severity, Medium confidence).
- **Key Code Idea:**
  ```python
  # checks/tls_cert.py lines 112-127
  if (
      inspection.cause == "certificate_evidence_unavailable"
      or (
          inspection.cause in ("expired", "not_yet_valid", "hostname_mismatch", ...)
          and (inspection.certificate_fingerprint is None or inspection.not_before is None)
      )
  ):
      resolved = cand.transition(
          FindingStatus.inconclusive,
          reason_code="certificate_evidence_unavailable",
          rationale="TLS verification failed, but stage-2 certificate evidence was unavailable...",
      )
  ```
  *Explanation:* If verification fails and Stage 2 was unable to collect the leaf certificate metadata, the scanner reports `inconclusive` rather than inventing an unverified explanation.
- **What could go wrong here:** An inspection fails due to an immediate socket disconnect. The check records status `error` with reason code `inspection_failed`.
- **Why it is written this way:** The check never claims "missing intermediate certificate" unless concrete chain evidence exists, and reports the exact trust store used (`system` vs `custom`).

---

### 14. `src/challenger/models.py`

- **Purpose in one sentence:** Defines the core observation and finding data models with state transition rules.
- **Main Classes & Functions:**
  - `Observation`: Raw evidence recorded during a check (timestamp, kind, evidence key-value dictionary).
  - `Finding`: An evaluated condition with an immutable state machine:
    - Statuses: `candidate`, `confirmed`, `rejected`, `inconclusive`, `error`.
    - `transition(new_status, severity, rationale)`: Method that advances a finding from `candidate` to its final resolution.
- **Key Code Idea:**
  ```python
  # models.py lines 79-83
  forbidden_from = {FindingStatus.rejected, FindingStatus.inconclusive, FindingStatus.error}
  if self.status in forbidden_from and new_status == FindingStatus.confirmed:
      raise ValueError(
          f"Illegal transition: cannot transition from '{self.status.value}' to 'confirmed'"
      )
  ```
  *Explanation:* Once a finding has been rejected, ruled inconclusive, or errored out, it can **never** be promoted to `confirmed`.
- **What could go wrong here:** A programmer mistakenly tries to assign a severity level to a `rejected` finding. Pydantic's `validate_severity` validator raises a `ValueError` because severity is only permitted on `confirmed` findings.
- **Why it is written this way:** Integrity. Guardrails in the data model prevent bugs in check modules from producing false-positive confirmed findings.

---

### 15. `src/challenger/report.py`

- **Purpose in one sentence:** Formats the complete scan results into a `ScanReport` schema and writes the JSON file safely to disk.
- **Main Classes & Functions:**
  - `MANDATORY_LIMITATIONS`: A fixed list of standard audit disclaimers included in every report.
  - `ScanReport`: The top-level schema holding timestamps, targets scanned, observations, findings, policy blocks, audit events, and limitations.
  - `write_json(report, path, storage_directory)`: Writes the formatted JSON report to disk, strictly enforcing directory boundary checks.
- **Key Code Idea:**
  ```python
  # report.py lines 48-52
  resolved_target = path.resolve()
  resolved_storage = storage_directory.resolve()
  if resolved_target != resolved_storage and resolved_storage not in resolved_target.parents:
      raise ValueError(f"Directory traversal rejected: '{path}' is outside '{storage_directory}'")
  ```
  *Explanation:* Prevents Directory Traversal attacks. If an attacker passes a path like `../../etc/report.json`, the resolver verifies the destination is inside `storage.directory`. If not, it aborts.
- **What could go wrong here:** The report directory doesn't exist yet. `write_json` calls `resolved_target.parent.mkdir(parents=True, exist_ok=True)` to create the directory hierarchy safely.
- **Why it is written this way:** Prevents overwriting arbitrary files on the host computer.

---

### 16. `src/challenger/exitcodes.py`

- **Purpose in one sentence:** Calculates the final numeric process exit code based on a strict hierarchy of priority rules.
- **Main Classes & Functions:**
  - Constants: `EXIT_SUCCESS = 0`, `EXIT_FINDINGS_FOUND = 1`, `EXIT_INVALID_CONFIG = 2`, `EXIT_AUTHORIZATION_FAILURE = 3`, `EXIT_INTERNAL_ERROR = 4`, `EXIT_CHECK_ERROR_OR_UNSUPPORTED = 5`.
  - `compute_exit_code(report, config)`: Evaluates scan results against configured severity thresholds.
- **Key Code Idea:**
  ```python
  # exitcodes.py lines 37-52
  # Precedence 5: Check if an ENABLED required check returned error or was unsupported
  required_checks = {"headers", "cookies", "cors", "tls_certificate"}
  ...
  if enabled_required_unsupported or has_required_error:
      return EXIT_CHECK_ERROR_OR_UNSUPPORTED
  ```
  *Explanation:* Enforces exit code precedence:
  $$3 \text{ (Auth)} > 2 \text{ (Config)} > 4 \text{ (Fatal)} > 5 \text{ (Check Error)} > 1 \text{ (Findings)} > 0 \text{ (Clean)}$$
- **What could go wrong here:** An optional check like `open_redirect` is unsupported. Because it is optional, it does not trigger exit code 5.
- **Why it is written this way:** Deterministic behavior in automation pipelines.

---

## 4. Follow One Request End to End

### Scenario A: A Successful Scan (`https://example.com/`)

Let's trace what happens when scanning `https://example.com/`:

1. **User runs command:**
   `python -m challenger scan config.yaml`
2. **`cli.py:scan()`**:
   - Calls `config.py:load_config("config.yaml")`.
   - Validates that `authorization.acknowledged == True`.
   - Normalizes target `https://example.com/` to hostname `"example.com"`, port `443`.
3. **`runner.py:run_scan()`**:
   - Creates a unique scan run ID: `"run-a1b2c3d4e5f6"`.
   - Calls `transport.request("GET", Target(scheme="https", hostname="example.com", port=443))`.
4. **`transport.py:request()`**:
   - **Step 4a (Policy):** Calls `policy.py:check_target()`. Confirms `"example.com"` is in `scope.allowed_hosts`.
   - **Step 4b (DNS):** Calls `resolver.py:resolve("example.com", 443)`. System DNS returns `["93.184.215.14"]`.
   - **Step 4c (IP Validation):** Calls `policy.py:select_pinned_ip()`. Verifies `93.184.215.14` is a public routable address (`is_global == True`). Pins `93.184.215.14`.
   - **Step 4d (Rate Limiter):** Calls `ratelimit.py:acquire(("https", "example.com", 443))`. Deducts 1 token.
   - **Step 4e (Socket Connect):** Opens raw TCP socket and calls `sock.connect(("93.184.215.14", 443))`.
   - **Step 4f (TLS Handshake):** Wraps socket with TLS context specifying `server_hostname="example.com"`. Validates certificate chain.
   - **Step 4g (Send HTTP):** Sends:
     ```http
     GET / HTTP/1.1
     Host: example.com
     Connection: close
     ```
   - **Step 4h (Parse Response):** Reads response stream. Caps headers at 64 KB and body at 1 MB. Returns `NetworkResponse(status_code=200, headers=[...], body=b"...")`.
   - **Step 4i (Audit):** Logs `AuditEvent(event_type="request", hostname="example.com", pinned_ip="93.184.215.14", decision="success", status_code=200)`.
5. **Checks Execute:**
   - **`checks/headers.py`:** Reads headers. Notices `Content-Security-Policy` is absent. Creates observation `run-obs-csp` and confirms finding `run-find-csp` (Severity: Low).
   - **`checks/cookies.py`:** Reads `Set-Cookie: session=xyz123; Path=/; Secure`. Notes cookie name `"session"` has `Secure`, but lacks `HttpOnly` and `SameSite`. Drops value `"xyz123"`. Records findings.
   - **`checks/cors.py`:** Sends 3 GET probes with `Origin: https://evil.invalid`, `https://attacker.invalid`, and `null`. Evaluates responses.
   - **`checks/tls_cert.py`:** Calls `transport.inspect_tls()`. Confirms certificate is valid and trusted. Finding is resolved to `rejected`.
6. **Report Generation:**
   - `runner.py` bundles findings and observations into `ScanReport`.
   - `report.py:write_json()` writes `data/scan-run-a1b2c3d4e5f6.json`.
7. **Exit Code:**
   - `exitcodes.py:compute_exit_code()` sees confirmed Low severity findings meeting threshold `low`. Returns exit code `1`.
   - CLI prints summary table to console and exits with code `1`.

---

### Scenario B: Target with an Expired Certificate

What happens when `https://lab.test:8443/` has an expired TLS certificate:

1. **`runner.py:run_scan()`** calls `transport.request("GET", Target("https", "lab.test", 8443))`.
2. **`transport.py:request()`** connects to the pinned IP and attempts TLS wrap:
   - Python's SSL library raises `ssl.SSLCertVerificationError: certificate has expired`.
   - The connection closes immediately without sending any HTTP data.
3. **`runner.py` catches the error:**
   - Records standardized `error` findings (`reason_code="request_failed"`) for `headers`, `cookies`, and `cors`.
   - **Does NOT drop the target.**
4. **`runner.py` executes `checks/tls_cert.py`:**
   - Calls `transport.inspect_tls(Target("https", "lab.test", 8443))`.
   - **Stage 1 (Verified Handshake):** Handshake fails with verification code `10` (certificate expired). Stage 1 classifies cause as `"expired"`.
   - **Stage 2 (Inspection Handshake):** Connects with an unverified handshake (`CERT_NONE`) solely to extract the certificate's leaf metadata: `not_before`, `not_after`, and `fingerprint`.
   - Returns `TLSInspection(cause="expired", not_after="2026-09-01T00:00:00Z", ...)`.
5. **`TLSCertCheck` resolves finding:**
   - Candidate finding transitions to `confirmed` (Medium severity, High confidence, `reason_code="certificate_expired"`).
6. **Exit Code:**
   - Because required enabled checks (`headers`, `cookies`, `cors`) encountered a request error, `exitcodes.py` assigns exit code `5` (`EXIT_CHECK_ERROR_OR_UNSUPPORTED`).

---

## 5. The 8 Key Safety Ideas

| # | Safety Principle | In Plain English | Enforcing Code Location | Proving Test |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Scope Allowlist** | Only hostnames explicitly listed in `scope.allowed_hosts` can ever be scanned. | [`src/challenger/net/policy.py:check_target()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/net/policy.py#L90) | `tests/test_policy.py::test_unauthorized_hostname_rejected` |
| **2** | **Destination IP Allowlist** | The target's resolved IP address must be globally routable (`is_global == True`). Private IPs, loopbacks, and cloud metadata IPs (`169.254.169.254`) are forbidden. | [`src/challenger/net/policy.py:validate_destination()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/net/policy.py#L38) | `tests/test_policy.py::test_default_config_rejects_loopback`, `test_metadata_rejected_in_lab_mode` |
| **3** | **DNS Pinning** | Hostnames are resolved to an IP once, validated, and pinned to the raw socket, preventing DNS rebinding attacks. | [`src/challenger/net/transport.py:request()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/net/transport.py#L118) | `tests/test_pinned_connect.py::test_request_connects_to_pinned_ip`, `test_rebinding_control_fails` |
| **4** | **TLS Hostname Verification** | All application data requests enforce strict certificate trust and SNI hostname verification (`check_hostname = True`, `CERT_REQUIRED`). | [`src/challenger/net/transport.py:request()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/net/transport.py#L143) | `tests/test_transport_hygiene.py::test_request_never_uses_unverified_context` |
| **5** | **Token-Bucket Rate Limiting** | Outgoing requests are metered per destination endpoint so the scanner never floods or crashes targets. | [`src/challenger/net/ratelimit.py:acquire()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/net/ratelimit.py#L60) | `tests/test_pinned_connect.py::test_rate_limiter_burst_and_refill` |
| **6** | **Fixed-Field Audit Log** | Telemetry logs strictly allow only 8 safe fields; headers, bodies, cookies, and tokens are structurally excluded. | [`src/challenger/audit.py:AuditEvent`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/audit.py#L6) | `tests/test_pinned_connect.py::test_audit_event_allowlist` |
| **7** | **Zero Cookie Value Storage** | Cookie values are discarded immediately upon reading; only cookie names and security flags are recorded. | [`src/challenger/checks/cookies.py:run()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/checks/cookies.py#L39) | `tests/test_checks_cookies.py::test_cookies_check_mixed_flags_and_session_severity`, `tests/test_runner.py::test_runner_all_bad_fixture_variant_full_scan` |
| **8** | **Honest Finding Statuses** | A candidate finding cannot be confirmed if rejected or inconclusive; findings represent configuration observations, never unfounded exploit claims. | [`src/challenger/models.py:transition()`](file:///D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/src/challenger/models.py#L78) | `tests/test_models.py::test_finding_transition_rules` |

---

## 6. How the Tests Work

### What Each Test File Proves

- `test_pinned_connect.py`: Validates the `PinnedTransport` socket lifecycle: DNS pinning, header size capping (64 KB), body truncation (1 MB), token-bucket rate limiter bursts, and audit log isolation.
- `test_policy.py`: Verifies firewall rules: loopback rejection, IPv4-mapped IPv6 loopbacks, cloud metadata bans, port allowlists, and hostname normalization.
- `test_models.py`: Verifies Pydantic models: ensures severity is `None` on non-confirmed findings and that illegal status transitions raise errors.
- `test_report.py`: Tests JSON report generation and verifies directory traversal attacks (like `../escape.json`) are blocked.
- `test_exitcodes.py`: Validates process exit code precedence rules ($3 > 2 > 4 > 5 > 1 > 0$).
- `test_checks_headers.py`: Tests the 5 header rules, accepted-absent exception handling, and duplicate conflicting header detection.
- `test_checks_cookies.py`: Tests parsing of `Secure`, `HttpOnly`, `SameSite`, heuristic session naming severity, and omission of secret values.
- `test_checks_cors.py`: Tests the CORS two-marker evaluation matrix, independent null-origin evaluations, wildcard+credential detection, and asserts test marker origins are never resolved or dialed.
- `test_checks_tls.py`: Tests certificate cause mapping (valid, expired, wrong hostname, self-signed, unknown CA, future date, and missing stage-2 evidence).
- `test_cli.py`: Tests command line invocation, exit codes on invalid YAML or unacknowledged authorization, and scan summary output.
- `test_runner.py`: End-to-end integration tests: bad-certificate handling, full scans against the "all bad" fixture, and zero cookie secret leakage.
- `test_transport_hygiene.py`: Abstract Syntax Tree (AST) inspection verifying that no file in `src/` calls raw `socket.getaddrinfo` except `net/resolver.py`, and that `request()` never uses `CERT_NONE`.

### How the Test Fixtures Work

1. **`PKIFixture` (`tests/fixtures/tls_server.py`):**
   - Generates an in-memory test Certificate Authority (Root CA) and private RSA key on the fly using the Python `cryptography` library.
   - Signs various certificate variants: a valid certificate for `lab.test`, an expired certificate, a certificate for the wrong domain (`other.test`), a self-signed certificate, an untrusted CA certificate, and a future-dated certificate.
2. **`ThreadedTLSServer` (`tests/fixtures/tls_server.py`):**
   - A real multi-threaded local TLS server running on `127.0.0.1` on an automatically assigned free port.
   - Can simulate compliant servers, CORS reflection servers, or the "all bad" variant (no security headers, insecure session cookie).
3. **`FakeResolver` (`src/challenger/net/resolver.py`):**
   - Intercepts hostname lookups and returns hardcoded IP answers (`{"lab.test": ["127.0.0.1"]}`) without making real DNS queries.
4. **Why tests have a `BrokenRebindingTransport`:**
   - In `test_pinned_connect.py:test_rebinding_control_fails`, a deliberately buggy transport is created that re-resolves the hostname after validation and connects to a second IP address (`127.0.0.2`).
   - This test acts as a **negative control**: it proves that our test assertion (`assert_pinned`) reliably detects and fails when a DNS rebinding flaw occurs.

### How to Run Tests in Windows PowerShell with uv

Run the entire test suite:
```powershell
uv run --with pytest pytest -v
```

Run a single test file:
```powershell
uv run --with pytest pytest tests/test_checks_cors.py
```

Run a specific test function by name:
```powershell
uv run --with pytest pytest tests/test_checks_cors.py -k "test_cors_both_reflected_with_credentials"
```

---

## 7. Glossary

- **AST (Abstract Syntax Tree):** A tree representation of source code structure that Python creates when parsing files. Used in `test_transport_hygiene.py` to inspect code rules automatically.
- **ALPN (Application-Layer Protocol Negotiation):** A TLS extension where client and server negotiate which protocol to speak (e.g., HTTP/1.1 vs HTTP/2) during the initial handshake.
- **Clickjacking:** An attack where an invisible frame trick visitors into clicking buttons on another site. Prevented by CSP `frame-ancestors` and `X-Frame-Options`.
- **CORS (Cross-Origin Resource Sharing):** HTTP headers that tell browsers whether JavaScript from other domains is allowed to read response data.
- **DNS (Domain Name System):** The internet's phonebook that translates human-friendly names (`example.com`) into numerical IP addresses (`93.184.215.14`).
- **DNS Pinning:** Resolving a domain name once, validating the IP address, and forcing all subsequent connections to use that exact verified IP address.
- **DNS Rebinding:** An attack where a domain name's DNS answer rapidly flips from a public IP to an internal private IP (like `127.0.0.1`) to bypass firewall checks.
- **Fixture:** Reusable test scaffolding (like an in-memory TLS server or mock certificate) set up before a test runs and torn down afterward.
- **Frozen Dataclass:** A Python class created with `@dataclass(frozen=True)` whose fields cannot be changed after creation, making instances immutable.
- **HSTS (HTTP Strict Transport Security):** A header (`Strict-Transport-Security`) instructing browsers to only connect via HTTPS for a specified duration.
- **IPv4-Mapped IPv6 Address:** A special IPv6 format (e.g., `::ffff:127.0.0.1`) used to represent an IPv4 address inside an IPv6 structure.
- **MIME-Type Sniffing:** When a browser guesses a file's format instead of trusting the server. Prevented by `X-Content-Type-Options: nosniff`.
- **Preflight Request:** An HTTP `OPTIONS` request sent by browsers before certain cross-origin requests to check permissions.
- **Protocol (in Python typing):** An interface definition specifying that an object must have certain methods or attributes, regardless of its class inheritance.
- **Pydantic:** A Python data-validation library that enforces strict type annotations and rules on configuration models.
- **SNI (Server Name Indication):** An extension to TLS where the client specifies which hostname it wishes to connect to during the TLS handshake.
- **Socket:** The fundamental operating system communication endpoint used to send and receive raw bytes over a network connection.
- **SSRF (Server-Side Request Forgery):** A security vulnerability where an attacker tricks a backend server into accessing internal, private network resources.
- **TLS (Transport Layer Security):** The cryptographic protocol (the modern successor to SSL) providing encryption and identity verification for HTTPS.
- **Token Bucket:** A rate-limiting algorithm where tokens fill a bucket over time; each request consumes a token, smoothing out traffic bursts.
- **TOCTOU (Time-of-Check to Time-of-Use):** A software bug where a condition is checked, but changes before it is used (such as DNS changing after a policy check).

---

## 8. Honest Gaps and Known Limitations

1. **HTTP/1.1 Only:** The custom transport exclusively speaks HTTP/1.1. It does not support HTTP/2 or HTTP/3 multiplexing.
2. **Redirects Not Followed:** The scanner intentionally returns 3xx redirect responses as-is and evaluates the headers/cookies on the redirect response itself.
3. **CORS Preflight Not Assessed:** The CORS check tests simple-request origin reflection (`GET` with `Origin`). It does not send preflight `OPTIONS` requests or assess allowed headers/methods.
4. **Open-Redirect Scanner Pending:** The `open_redirect` check flag exists in `config.py`, but the active scanner logic has not yet been built.
5. **No Cipher Suite or Protocol Version Assessment:** The TLS check inspects leaf certificate metadata (validity dates, SAN match, issuer), but does not benchmark cipher suite strengths or deprecated TLS versions (e.g., TLS 1.0/1.1).
6. **SQLite Storage & HTML Reports Pending:** Scan reports are currently output as JSON files. SQLite database persistence and Jinja2 HTML report rendering are planned for a later milestone.
7. **IPv6 Routing Assumption:** `SystemResolver` returns both IPv4 and IPv6 addresses. If a remote host only provides an IPv6 address and the local host machine or network lacks IPv6 routing, the connection will fail with a network error.

---

## 9. "Try It Yourself" Hands-On Exercises

Here are 5 safe, educational exercises you can run to explore the codebase.

### Exercise 1: Trigger Gate 1 Authorization Failure (Exit Code 3)
- **Goal:** See how the scanner prevents unauthorized scans before any packets are sent.
- **Action:** Open `config.yaml` and set `authorization.acknowledged: false`.
- **Command:**
  ```powershell
  uv run python -m challenger scan config.yaml
  ```
- **Expected Result:** The scan immediately halts, prints `Authorization Error: Scan authorization not acknowledged`, and exits with code `3` (`$LASTEXITCODE` is 3).

---

### Exercise 2: Trigger Pydantic Extra-Field Rejection (Exit Code 2)
- **Goal:** See how `StrictModel` catches configuration typos.
- **Action:** Add an invalid line `favorite_color: blue` to the bottom of `config.yaml`.
- **Command:**
  ```powershell
  uv run python -m challenger scan config.yaml
  ```
- **Expected Result:** Pydantic rejects the file: `Configuration error: 1 validation error for AppConfig ... Extra inputs are not permitted [type=extra_forbidden]`. Exits with code `2`. Revert the edit afterward.

---

### Exercise 3: Run the Single CORS Origin-Reflection Test
- **Goal:** Run one targeted test and observe the test output.
- **Command:**
  ```powershell
  uv run --with pytest pytest tests/test_checks_cors.py -k "test_cors_both_reflected_with_credentials" -v
  ```
- **Expected Result:** Pytest runs 1 test and outputs `PASSED [100%]` in under a second.

---

### Exercise 4: Test Loopback SSRF Protection Directly
- **Goal:** Verify that policy engine blocks local loopback addresses by default.
- **Command:**
  ```powershell
  uv run python -c "from challenger.net.policy import validate_destination, PolicyError; from challenger.config import LabConfig; validate_destination('127.0.0.1', lab=LabConfig(enabled=False))"
  ```
- **Expected Result:** Python raises `challenger.net.policy.PolicyError: IP 127.0.0.1 is not globally routable (loopback/private forbidden)`.

---

### Exercise 5: Inspect the Real End-to-End Test Against the "All Bad" Fixture
- **Goal:** Run the full end-to-end integration test that spins up the local TLS server and verifies all findings and zero secret leakage.
- **Command:**
  ```powershell
  uv run --with pytest pytest tests/test_runner.py -k "test_runner_all_bad_fixture_variant_full_scan" -s
  ```
- **Expected Result:** Passes with 10 confirmed findings (5 headers, 3 cookies, 2 CORS), 1 rejected finding (valid TLS cert), and verifies the session secret never leaked into the report or audit log.
