# ITADORI — Technical Research Report

**Product:** ITADORI security scanner (package `security-challenger-mvp` v0.1.0, command-line tool `challenger`)
**Source reviewed:** `D:\Downloads\security_challenger_mvp_starter\security_challenger_mvp` — full source code, reviewed 2026-11-06
**Status:** 827 automated tests passing; 48 security checks implemented

---

## 1. Project Overview

ITADORI is a web application security scanner built for one job: testing systems you own or are explicitly authorized to test. Its core principle is proof. The scanner only reports a vulnerability when it can reproduce the evidence; anything it cannot prove is marked as rejected or inconclusive rather than guessed.

The tool is written entirely in Python and runs on Windows, Linux, and macOS. It is aimed at security engineers, development teams running quality gates in CI/CD, and organizations assessing their own applications. The stated project goal is to match and then exceed the capabilities of the competing scanner "Sukuna".

## 2. Architecture and Codebase

The codebase contains 128 source modules organized into clear layers. A scan flows through the following stages:

1. The command-line interface reads a YAML configuration file and validates it strictly — unknown or misspelled settings are rejected immediately.
2. An authorization gate confirms the operator has acknowledged permission to test the target. Without this, the scan stops before any network traffic is sent.
3. A crawler and discovery layer maps the target and builds a list of pages and endpoints.
4. A custom network transport sends all requests. It enforces scope rules, prevents the scanner from being redirected to internal networks, and applies rate limiting.
5. Security checks run in a defined order, and multiple targets can be scanned in parallel.
6. A verification stage re-tests potential findings before they are confirmed.
7. Results are written to reports in six formats and stored in a local SQLite database for history and comparison.

The tool also includes a local web dashboard and a multi-user REST API with role-based access (admin, analyst, viewer).

## 3. Reconnaissance and Attack-Surface Discovery

Before testing for vulnerabilities, the scanner maps everything the target exposes:

- Crawls pages and extracts links, forms, and parameters, with an optional real-browser mode for JavaScript-heavy sites.
- Mines JavaScript files for hidden endpoints and outdated libraries with known vulnerabilities.
- Reads robots.txt and sitemaps for paths the site itself advertises.
- Finds subdomains passively through public certificate logs, without contacting the target, and detects abandoned subdomains that could be taken over.
- Scans a bounded list of common network ports on the target's own server.
- Identifies the technology stack, web application firewall, and content delivery network from passive evidence only.
- Searches page content for leaked secrets such as API keys; findings are recorded as secure hashes, never the secret itself.
- Checks email security records (SPF and DMARC) and supports authenticated crawling after logging in through a form.

Duplicate pages are filtered out automatically, so the scanner does not waste time testing the same page twice.

## 4. Vulnerability Detection Engine

The scanner implements 48 checks, organized by attack phase. Testing deliberately stops at proving a vulnerability exists — it never installs anything, maintains access, or extracts data.

- **14 reconnaissance checks:** technology fingerprinting, firewall detection, dependency auditing, TLS certificate validation, exposed sensitive files, port scanning, and more.
- **10 delivery-phase checks:** security headers, cookie flags, cross-origin rules, open redirects, GraphQL exposure, cache behavior, CSRF and session weaknesses, and a rule engine that runs custom data-driven checks.
- **24 exploitation-confirmation checks:** cross-site scripting (including a real browser for DOM-based cases), SQL injection, server-side request forgery, template injection, file inclusion, command injection, XML and NoSQL injection, access-control failures (IDOR), request smuggling, race conditions, WebSocket and gRPC weaknesses, and prompt-injection tests against AI features in the target.

Safety discipline is strict: all payloads are harmless, only known parameters are tested, and every single probe receives an explicit verdict. Before an injection finding is confirmed, an automatic verification protocol replays the test with harmless values; if the same signal appears without the attack payload, the finding is rejected as a false positive.

## 5. AI and Threat Intelligence

The scanner enriches its findings with live threat intelligence from three public sources: the US National Vulnerability Database (CVE records), CISA's Known Exploited Vulnerabilities catalog (vulnerabilities under active attack), and FIRST's EPSS service (the probability that a vulnerability will be exploited). Each finding is mapped to industry-standard weakness categories (CWE, OWASP Top 10) and to SOC 2 and ISO 27001 compliance controls, then assigned a priority from P1 (actively exploited) to P4 (informational).

For honesty: the scanner does **not** use AI or large language models in its own analysis. Its "LLM security" check tests AI features in the *target* application (for example, whether a chatbot can be tricked into following attacker instructions) — it is not an AI feature of the scanner itself.

## 6. Execution, Security, and Verification

The scanner is designed so it cannot be misused or leak data:

- **Authorization first:** the operator must explicitly acknowledge authorization in the configuration; the scan refuses to start otherwise.
- **Scope enforcement:** only approved hosts and ports are contacted, over HTTPS only. Internal network addresses and cloud metadata endpoints are permanently blocked.
- **Rate limiting:** requests are paced per server so the scanner never overloads the target.
- **Data protection:** cookie values, tokens, and response bodies are never stored. Audit logs structurally cannot record sensitive data, and evidence snippets are capped at 200 characters.
- **Safe active testing:** intrusive checks are off by default and display a clear warning banner when enabled.
- **Independent re-verification:** a dedicated command re-tests any finding on demand to confirm whether it still exists after a fix.

## 7. Reporting, Integrations, and Performance

Reports are produced in six formats: JSON, HTML, SARIF (for GitHub and CI tooling), Markdown, plain text, and PDF. Every scan is saved to a local database, enabling history browsing, accepted baselines, difference reports between scans (new, fixed, and unchanged issues), and quality gates that pass or fail a CI pipeline by severity. Additional integrations include Slack/Discord webhook alerts, issue-tracker ticket export, and automatic chaining of related findings into full attack narratives.

Measured performance on real authorized targets:

- dicompute.ai: 50 targets, 10,637 requests, **25 minutes 55 seconds** with 8 parallel workers (previously 4–6 hours).
- gocloudx.com: 24 targets in 17.3 minutes, zero errors.
- A full crawl of roughly 95 targets is now estimated at **60–90 minutes**, down from 10–14 hours before parallelization.

The main speed limit is the per-server rate limit, which is deliberate: the scanner will not flood a target.

## 8. Testing, Limitations, and Competitive Analysis

**Testing:** 109 test modules with 827 tests, all running offline against local fixtures — no test ever touches the internet. The scanner has been validated on three real, authorized targets, with every confirmed finding re-checked manually.

**Honest limitations:** some checks need extra setup to produce results (two accounts for access-control testing, a public callback listener for blind vulnerabilities); until then they report "inconclusive" rather than guessing. Only HTTPS targets are supported, and a rejected result never proves a target is safe.

**Known weaknesses, found by our own verification:** two confirmed findings on real scans were later proven false positives — a timing-based command-injection alert caused by network load, and a template-injection alert caused by random numbers in page content. Both root causes are documented with fixes designed. The reporting of header issues can also go stale on sites that deploy frequently.

**Comparison with Sukuna:** their scanner covers business-logic and OpenAPI testing, which ITADORI does not yet have. ITADORI covers subdomain discovery, vulnerability enrichment, out-of-band callbacks, port scanning, and AI-feature testing, which Sukuna lacks — and Sukuna's documentation overstates its real code. The next planned improvements, in priority order: strengthen template-injection verification, re-verify timing-based findings before confirming, record target URLs on all findings, deploy a public callback listener, and add a second vulnerability database source.

---

*Note: the project's README describes the original 5-check prototype and is out of date; this report reflects the current code.*
