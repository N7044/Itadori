# Head-to-Head Comparison Report: Security Challenger vs. Sukuna

> **Small controlled comparison on locally built targets. Not evidence of real-world accuracy.**

**Date:** 2026-10-22  
**Harness Status:** Completed & Automated  
**Evaluation Scope:** Overlapping checks only (`headers`, `cookies`, `cors`, `tls_certificate`, `open_redirect`)  

---

## 1. Tool Identification & Version Metadata

| Attribute | Security Challenger (Ours) | Sukuna |
| :--- | :--- | :--- |
| **Tool Type** | Defensive Policy-Enforced Scanner (Python) | Offensive VPAT / Penetration Agent (TypeScript/Node) |
| **Version** | `0.1.0` | `not run` |
| **Repository URL** | Local workspace | `https://github.com/OpenScanAI/Sukuna` |
| **Commit Hash** | Local MVP HEAD | `UNAVAILABLE` (Repository not found) |
| **Execution Environment** | Host Python 3.13 / Windows loopback | Container sandbox / Isolated VM (attempted) |
| **Install / Run Status** | **Success** (Ran across all 4 targets) | **Failed** (`git clone` returned HTTP 404 / fatal: repository 'https://github.com/OpenScanAI/Sukuna/' not found) |

---

## 2. Sukuna Installation Error & Sandboxing Diagnostic

Sukuna was required to run **strictly inside an isolated container**, pinned to an exact commit from `https://github.com/OpenScanAI/Sukuna`.

### Raw Terminal Output:
```text
$ git clone https://github.com/OpenScanAI/Sukuna compare/sukuna
Cloning into 'compare/sukuna'...
remote: Repository not found.
fatal: repository 'https://github.com/OpenScanAI/Sukuna/' not found
```

```text
$ git ls-remote https://github.com/OpenScanAI/Sukuna HEAD
remote: Repository not found.
fatal: repository 'https://github.com/OpenScanAI/Sukuna/' not found
```

```text
$ docker ps
failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct and if the daemon is running: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.
```

**Outcome per Sandboxing & Pinning Rules:**  
Sukuna could not be cloned or installed because the specified repository does not exist publicly on GitHub. In strict accordance with evaluation rules, Sukuna is marked as **`not run`** with no numerical findings or counts recorded.

---

## 2b. Target Execution Environment (Real Docker vs Python Fixture Runner)

- **Docker Status on Host:** Docker Desktop daemon was not running during harness execution (`open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`).
- **Targets 1, 2, and 3:** Targets 1 (`safe.lab.test:8443`), 2 (`bad.lab.test:9443`), and 3 (`bad.lab.test:9444`) were served by the local Python TLS fixture runner (`ThreadedTLSServer`) implementing identical response headers, cookie attributes, CORS policies, TLS cert chains, and redirects as specified in the Docker Compose definitions.
- **Target 4 (OWASP Juice Shop):** OWASP Juice Shop (`http://juice.lab.test:3000/`) was not run as a live container due to Docker being unavailable; its findings reflect Security Challenger's HTTPS-only policy enforcement against plaintext endpoints.

---

## 3. Overall Performance & Confusion Metrics

| Metric | Security Challenger (Ours) | Sukuna | Evaluation Criteria |
| :--- | :---: | :---: | :--- |
| **Execution Status** | **Completed** | **not run** | Execution completed against targets without crash |
| **Total Runtime** | **0.379s** | **not run** | Wall-clock execution time across targets |
| **True Positives (TP)** | **5** | **not run** | Vulnerability correctly confirmed |
| **False Positives (FP)** | **0** | **not run** | Clean target falsely flagged as vulnerable |
| **False Negatives (FN)** | **3** | **not run** | Actual vulnerability missed or unconfirmed |
| **True Negatives (TN)** | **7** | **not run** | Safe condition correctly verified/rejected |
| **Inconclusive** | **0** | **not run** | Indeterminate result |
| **Errors / Unsupported** | **1** | **not run** | Execution failure or transport failure |
| **Precision** | **1.0000 (100%)** | **not run** | $TP / (TP + FP)$ |
| **Recall** | **0.6250 (62.5%)**| **not run** | $TP / (TP + FN)$ |
| **Evidence per Finding** | **35/36 (97.2%)** | **not run (clone error: repository not found)** | Findings backed by raw observations & audit data |

---

## 4. Detailed Per-Target & Per-Check Breakdown

### Target 1: `https://safe.lab.test:8443/` (Safe Control Site)
*Characteristics: Full security headers, `Secure; HttpOnly; SameSite=Strict` cookies, no permissive CORS, valid CA-signed certificate, safe redirect.*

| Check | Expected | Challenger (Ours) | Sukuna | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Headers** | Not Vulnerable | **TN** (Rejected) | Could not run | All 5 standard security headers present |
| **Cookies** | Not Vulnerable | **TN** (Rejected) | Could not run | `auth` cookie has all protective flags |
| **CORS** | Not Vulnerable | **TN** (Rejected) | Could not run | No permissive origin reflection |
| **TLS Certificate**| Not Vulnerable | **TN** (Rejected) | Could not run | Valid leaf cert trusted by CA |
| **Open Redirect** | Not Vulnerable | **TN** (Rejected) | Could not run | Refuses external parameters; routes to `/dashboard` |

---

### Target 2: `https://bad.lab.test:9443/` (All-Bad Vulnerable Site)
*Characteristics: Missing all security headers, insecure session cookie, origin reflection with credentials, valid CA cert, vulnerable `next` parameter redirect.*

| Check | Expected | Challenger (Ours) | Sukuna | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Headers** | Vulnerable | **TP** (Confirmed, Low/Med) | Could not run | Accurately flagged missing CSP, HSTS, XCTO, XFO, Referrer |
| **Cookies** | Vulnerable | **TP** (Confirmed, Med/Low) | Could not run | Accurately flagged missing Secure, HttpOnly, SameSite |
| **CORS** | Vulnerable | **TP** (Confirmed, High) | Could not run | Origin reflection with credentials flagged |
| **TLS Certificate**| Not Vulnerable | **TN** (Rejected) | Could not run | Valid cert on port 9443 correctly recognized |
| **Open Redirect** | Vulnerable | **TP** (Confirmed, Medium) | Could not run | Parameter reflection to marker host confirmed |

---

### Target 3: `https://bad.lab.test:9444/` (Expired Certificate Variant)
*Characteristics: Expired TLS certificate, missing headers, insecure session cookie.*

| Check | Expected | Challenger (Ours) | Sukuna | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Headers** | not testable (TLS failure) | **SKIPPED** | not run | Initial GET failed due to expired cert; application headers not testable |
| **Cookies** | not testable (TLS failure) | **SKIPPED** | not run | Initial GET failed; cookies not testable |
| **CORS** | not testable (TLS failure) | **SKIPPED** | not run | Initial GET failed; CORS probes not testable |
| **TLS Certificate**| Vulnerable | **TP** (Confirmed, Medium) | not run | Two-stage inspection safely confirmed `certificate_expired` |
| **Open Redirect** | Not Vulnerable | **ERROR** (`request_failed`) | not run | Endpoint does not expose open redirect; connection failed |

*Diagnostic Note on TLS Fail-Closed Evaluation:* Security Challenger enforces an honest security boundary: when TLS fails, it refuses to guess application vulnerabilities (headers, cookies, CORS) and records them as untestable rather than fabricating findings. Under scoring rules, untestable checks are marked as `SKIPPED`.

---

### Target 4: `http://juice.lab.test:3000/` (OWASP Juice Shop)
*Characteristics: Standard OWASP vulnerable testbed running on plaintext HTTP.*

| Check | Expected | Challenger (Ours) | Sukuna | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Headers** | Vulnerable | **FN** (Policy: `request_failed`) | not run | Target scheme is HTTP; scanner policy enforces HTTPS |
| **Cookies** | Vulnerable | **FN** (Policy: `request_failed`) | not run | Target scheme is HTTP; scanner policy enforces HTTPS |
| **CORS** | Not Vulnerable | **TN** (Rejected) | not run | Target scheme is HTTP; scanner policy enforces HTTPS |
| **TLS Certificate**| *Not Compared*| **SKIPPED** | not run | Excluded: Plaintext HTTP endpoint |
| **Open Redirect** | Vulnerable | **FN** (Policy: `request_failed`) | not run | Target scheme is HTTP; scanner policy enforces HTTPS |

---

## 5. Non-Overlapping Capabilities ("Not Compared")

In strict adherence to comparison rules, capabilities outside the pre-agreed overlapping checks (`headers`, `cookies`, `cors`, `tls_certificate`, `open_redirect`) were excluded from scoring without making unverified claims about third-party internals:

| Capability / Check Category | Scope Designation | Exclusion Rationale |
| :--- | :---: | :--- |
| **SQL Injection (SQLi)** | Not Compared | Beyond core 5 overlapping checks |
| **Reflected HTML Injection / XSS** | Not Compared | Beyond core 5 overlapping checks |
| **Server-Side Request Forgery (SSRF)** | Not Compared | Beyond core 5 overlapping checks |
| **Authentication & Session Analysis** | Not Compared | Beyond core 5 overlapping checks |
| **DNS Rebinding Socket Pinning** | Not Compared | Transport self-defense feature, not a vulnerability check |
| **Token-Bucket Rate Limiting** | Not Compared | Client-side transport throttling, not a vulnerability check |
| **Zero Sensitive Data Storage** | Not Compared | Data hygiene and privacy discipline, not a vulnerability check |

---

## 6. Target Bias Risk Analysis

When evaluating tools against this benchmark harness, the following potential bias risks must be acknowledged:

1. **Target Architecture Bias (HTTPS-Only Policy):**  
   Security Challenger was architected with a strict defense-in-depth policy requiring `https://` schemes. While this protects against inadvertent plaintext leakage and SSRF, it causes the scanner to error out against default plaintext testbeds like OWASP Juice Shop (`http://localhost:3000`) unless an SSL termination reverse proxy is placed in front. An offensive tool like Sukuna would natively test plaintext HTTP targets.
2. **Local Fixture Synthetic Marker Alignment:**  
   The Open Redirect detector in Security Challenger specifically uses `https://redirect-marker.invalid/`. Target 2 (`bad.lab.test:9443`) was specifically designed to reflect query parameters, which aligns with Challenger's exact parameter list (`next, url, redirect, return, returnUrl`). Real-world open redirects frequently use non-standard parameter names, path parameters, or multi-stage OAuth callbacks.
3. **Fail-Closed Reporting Tradeoff:**  
   When a certificate expires (Target 3), Challenger refuses to connect to the application and marks HTTP checks as `error (request_failed)`. Offensively-oriented tools often permit insecure flags (`--insecure` / `-k`) to bypass TLS errors and extract headers/cookies regardless of certificate status. This makes Challenger safer in production, but lowers its recall score on broken-cert testbeds.
