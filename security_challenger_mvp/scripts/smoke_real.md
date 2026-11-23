# Real-World Manual Smoke Test Guide

This document describes how to safely smoke-test Security Assessment Challenger's first end-to-end slice against a real-world target.

> [!WARNING]
> Only run assessments against hosts and networks you explicitly own or have documented permission to test. Unauthorized scanning is unethical and potentially illegal.

---

## Prerequisites

1. Python 3.12+ (or 3.13) with dependencies installed (`uv sync` or standard `pip install`).
2. An authorized target domain that you own or have explicit authorization to assess.
3. Network connectivity with outbound HTTPS access on port 443.

---

## Step 1: Create Your Real Configuration

1. Copy the template configuration file:
   ```bash
   cp config.yaml config.real.yaml
   ```
2. Edit `config.real.yaml`:
   - Set `authorization.acknowledged: true` (confirms you are authorized).
   - Set `scope.allowed_hosts: ["your-domain.com"]`.
   - Set `targets: ["https://your-domain.com/"]`.
   - (Optional) Configure `checks.headers.accepted_absent` if you have specific headers intentionally omitted (e.g. `["Referrer-Policy"]`).

Sample `config.real.yaml`:
```yaml
authorization:
  acknowledged: true

scope:
  allowed_hosts:
    - "example.com"
  allowed_schemes:
    - "https"
  allowed_ports_by_scheme:
    https:
      - 443

rate_limiting:
  requests_per_second: 2.0
  burst_allowance: 4

limits:
  timeout_seconds: 10.0
  max_redirects: 0
  max_body_bytes: 1048576

checks:
  headers:
    enabled: true
    accepted_absent: []
  cookies:
    enabled: true
  cors:
    enabled: false
  tls_certificate:
    enabled: false
  open_redirect:
    enabled: false

storage:
  directory: "./data"
  database: "./data/scans.sqlite3"

reporting:
  severity_threshold: "low"
  formats:
    - "json"

targets:
  - "https://example.com/"
```

---

## Step 2: Run the Scan

Run the scanner via the CLI module:

```bash
python -m challenger scan config.real.yaml
```

Alternatively, if installed via entry point:
```bash
challenger scan config.real.yaml
```

---

## Expected Output

1. **Console Summary**:
   - Run ID, timestamp, and target count.
   - Breakdown of findings (High, Medium, Low, Info, Inconclusive, Rejected).
   - Exit status indicator.
2. **JSON Report**:
   - Saved under the configured storage directory (e.g. `./data/scan-<run_id>.json`).
   - Contains complete observations, candidate & confirmed findings, and mandatory audit limitations.
3. **Exit Code**:
   - `0`: Scan succeeded; no findings met or exceeded the configured `reporting.severity_threshold`.
   - `1`: Scan succeeded; one or more findings met or exceeded the severity threshold (e.g., missing baseline headers or non-compliant cookie flags).

---

## Real-World Edge Cases & What to Watch For

When testing against live web applications, observe how the pinned transport handles real-world network stacks:

1. **IPv6-Only Hosts**:
   - `SystemResolver` resolves AAAA records if present.
   - If the remote server only provides IPv6 and the local OS or ISP lacks IPv6 routing, the connection may fail.
2. **Corporate Proxies and Custom Trust Stores**:
   - TLS verification strictly relies on standard trust bundles (via Python's `ssl.create_default_context()`).
   - If you are behind an enterprise TLS inspection proxy (MITM), connections will fail TLS verification unless the enterprise root CA is installed in the system/certifi trust store.
3. **HTTP/2-Only Servers**:
   - The transport currently speaks HTTP/1.1 over TLS with ALPN negotiation preferring `http/1.1`.
   - Servers that refuse HTTP/1.1 will terminate the TLS handshake.
4. **Slow, Large, or Chunked Responses**:
   - `limits.timeout_seconds` defaults to 10 seconds.
   - `limits.max_body_bytes` caps responses (default 1 MB). Bodies exceeding this cap have `body_truncated: true` and are truncated safely.
5. **Redirects (3xx Responses)**:
   - The scanner does not follow HTTP redirects. It returns 3xx responses as-is to evaluate the initial response headers and cookies.
   - Observations on 3xx responses note `non_200_response` in evidence.

---

## Reporting Bugs

If you encounter unexpected crashes, transport failures, or schema discrepancies, report them with:

1. The configuration file used (redact any sensitive internal hostnames or IP ranges).
2. The exit code returned by the CLI (`echo $?` or `$LASTEXITCODE`).
3. Full console output / trace.
4. The generated JSON report (`./data/scan-<run_id>.json`). Note: Cookie values are never recorded by design, so reports are safe to share without credential exposure.
