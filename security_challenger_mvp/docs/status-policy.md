# Itadori Finding Status Policy (A1)

This document defines the authoritative semantics for `FindingStatus` across Weapon 1 (`scan`) and enforces the boundary between unverified heuristics, inconclusive probes, and verified security findings.

## 1. Allowed `FindingStatus` Values & Severity Contract

Every `Finding` MUST use one of five `FindingStatus` states (`src/challenger/models.py`):

- **`confirmed`**: Independent, target-specific verification proved the security condition or exposure holds on the probed target without matching a catch-all/soft-404 baseline or public-resource false positive. **Must carry a non-`None` `Severity`** (`informational`, `low`, `medium`, `high`, `critical`).
- **`candidate`**: Heuristic signal, version-inferred intelligence (`known_vulnerable_version_candidate`), parser error, bare reflection, or unauthenticated public-endpoint observation where exploitability or privacy boundary was **not** proven. **Must have `severity=None`**.
- **`rejected`**: Probe completed cleanly against a responsive target and its negative/safety predicate held (e.g., payload not reflected, catch-all soft-404 matched, `refute_gate` falsified the claim). **Must have `severity=None`**. (Note: `rejected` is never proof of overall safety—only that the specific probe did not trigger.)
- **`inconclusive`**: Target precondition missing (no auth configured, no tokens/WS/gRPC, public/echo behavior indistinguishable from vulnerability, resolver/OOB unavailable, or non-200 where 200 is required). **Must have `severity=None`**.
- **`error`**: Unexpected check/transport internal error interrupted evaluation. **Must have `severity=None`**.

### Allowed Transitions (`Finding.transition`)
- `candidate -> confirmed` (with explicit non-`None` `severity`)
- `candidate -> rejected` / `inconclusive` / `error` (`severity=None`)
- `rejected`, `inconclusive`, and `error` **MUST NEVER** transition to `confirmed`.

## 2. Headline Surface Rule (`exploitable_by_anyone`)

A finding appears in the headline **Exploitable by Anyone** section (`report.is_exploitable_by_anyone`) **only** when ALL four conditions hold:
1. `status == "confirmed"`
2. `auth_context == "unauthenticated"`
3. `severity in ("high", "critical")`
4. Not solely backed by unverified parallel timing evidence (timing confirmations must survive serial re-verification).

## 3. Anti-False-Positive Rules for High/Critical Checks

1. **Catch-all / SPA Soft-404 Suppression (`net/soft404.py`)**: Every HTTP check can obtain the origin's cached soft-404 baseline via `ctx.get_soft404_baseline()`. A response indistinguishable from the catch-all baseline MUST NOT emit `confirmed` (suppress to `rejected` or `inconclusive` depending on check semantics).
2. **Public-Resource Guard (Auth & Ownership)**: Unauthenticated access to numeric/parameterized resources (`idor`), tokens (`jwt_security alg=none`), or cached pages (`cache_deception`) MUST NOT be promoted to `confirmed` unless an anonymous baseline proves an authorization/privacy boundary exists (e.g., anonymous `401`/`403`/redirect or private-data signal) or configured credentials change access outcomes.
3. **Echo-Endpoint Guard**: Checks injecting canaries (`llm_security`, reflection/header checks) MUST guard against generic request-echo endpoints so mirrored input never upgrades to `confirmed`.
4. **Verification Gates**: Differential/error injection checks apply `refute_gate` (or serial timing re-verification) before emitting `confirmed`.
