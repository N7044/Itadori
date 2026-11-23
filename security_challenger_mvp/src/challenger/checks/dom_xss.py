"""DOM XSS verification in a real headless browser.

Static reflection analysis can say "the payload came back in the HTML" — it
cannot say whether a browser would EXECUTE it. This check closes that gap:
each candidate parameter (query string or URL fragment) is loaded in real
Chromium carrying a marker payload with a benign execution canary
(`<img src=x onerror=window.__challenger_dom_xss=1>`). After render, the page
is asked whether the canary fired.

Verdicts are strict:
- confirmed: the canary executed in the browser (sink actually fired).
- inconclusive: the marker rendered as a live HTML element but did not
  execute in this page context.
- rejected: marker absent or only present in inert/escaped form.

Scope discipline mirrors the headless crawler: every request the browser
makes passes through a route interceptor enforcing configured scope; the
browser is launched with --host-resolver-rules when a checked resolver is
present so lab/pinned setups resolve identically to PinnedTransport.
"""

from __future__ import annotations

import re
import time
import urllib.parse
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.config import normalize_hostname
from challenger.crawler_headless import (
    HeadlessCrawlerError,
    _prepare_browser_environment,
    is_browser_request_allowed,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation

_CANARY_GLOBAL = "window.__challenger_dom_xss"


def build_payloads(token: str) -> list[tuple[str, str]]:
    """(payload, canary_text) pairs, execution-first."""
    return [
        (
            f'<img src=x onerror="{_CANARY_GLOBAL}=1" data-c="{token}">',
            token,
        ),
        (
            f'"><svg onload="{_CANARY_GLOBAL}=1" data-c="{token}">',
            token,
        ),
    ]


class DOMXSSCheck:
    """Verify DOM/reflected XSS by executing payloads in headless Chromium."""

    name = "dom_xss"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "dom_xss", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if not ctx.target:
            return CheckResult()

        params = list(getattr(cfg, "parameters", None) or [])
        if not params and ctx.target.query:
            params = [k for k, _ in urllib.parse.parse_qsl(ctx.target.query)]
        probe_hash = bool(getattr(cfg, "probe_hash", True))

        if not params and not probe_hash:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-domxss-noparams",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="dom_xss_execution",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            "No candidate parameters (none configured, target has no "
                            "query string) and fragment probing disabled."
                        ),
                        reason_code="no_candidate_parameters",
                        verification_predicate="candidates > 0 == False",
                        references=["CWE-79"],
                        target_origin=ctx.target.origin,
                        stable_key="dom_xss_none",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        try:
            evidence = self._verify_in_browser(ctx, params, probe_hash)
        except HeadlessCrawlerError as exc:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-domxss-headless",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="dom_xss_execution",
                        status=FindingStatus.error,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Browser verification unavailable: {exc}",
                        reason_code="headless_unavailable",
                        verification_predicate="headless_available == True",
                        references=["CWE-79"],
                        target_origin=ctx.target.origin,
                        stable_key="dom_xss_headless",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        observations: list[Observation] = []
        findings: list[Finding] = []
        for item in evidence:
            obs_id = f"{ctx.run_id}-obs-domxss-{uuid.uuid4().hex[:8]}"
            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    timestamp=ctx.current_iso_timestamp,
                    kind="dom_xss_probe",
                    evidence=item,
                    body_truncated=False,
                )
            )
            findings.append(self._verdict(ctx, item, obs_id))
        return CheckResult(observations=observations, findings=findings)

    # ---------- browser layer ----------

    def _verify_in_browser(
        self,
        ctx: CheckContext,
        params: list[str],
        probe_hash: bool,
    ) -> list[dict]:
        _prepare_browser_environment()
        try:
            from playwright.sync_api import sync_playwright
            from playwright.sync_api import TimeoutError as PlaywrightTimeout
        except ImportError as exc:
            raise HeadlessCrawlerError(
                "DOM XSS verification requires the 'headless' extra: "
                "uv pip install '.[headless]' && python -m playwright install chromium"
            ) from exc

        token = uuid.uuid4().hex[:8]
        payloads = build_payloads(token)

        base_url = self._target_url(ctx)
        host = normalize_hostname(ctx.target.hostname or "")
        allowed_hosts = {h.lower() for h in ctx.config.scope.allowed_hosts}
        nav_timeout_ms = int(ctx.config.limits.timeout_seconds * 1000)
        min_interval = 1.0 / max(ctx.config.limits.requests_per_second, 0.1)

        # Build the work list: (injection_point, param, url)
        work: list[tuple[str, str | None, str]] = []
        for param in params:
            for payload, _ in payloads:
                work.append(("query", param, self._inject_query(ctx, param, payload)))
        if probe_hash:
            payload, _ = payloads[0]
            sep = "&" if urllib.parse.urlsplit(base_url).query else ""
            work.append(("fragment", None, f"{base_url}#{urllib.parse.quote(payload)}"))

        results: list[dict] = []
        last_load = 0.0
        with sync_playwright() as pw:
            launch_args: list[str] = []
            if ctx.dns_resolver is not None:
                try:
                    answers = ctx.dns_resolver.resolve(host, ctx.target.port or 443)
                    if answers:
                        launch_args.append(
                            f"--host-resolver-rules=MAP {host} {answers[0]}"
                        )
                except Exception:
                    pass
            launch_kwargs: dict = {"headless": True}
            if launch_args:
                launch_kwargs["args"] = launch_args
            browser = pw.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context(ignore_https_errors=True)
                context.set_default_timeout(nav_timeout_ms)

                def _route(route):
                    if is_browser_request_allowed(
                        route.request.url, host, allowed_hosts, True
                    ):
                        route.continue_()
                    else:
                        route.abort()

                def _attempt(url: str) -> dict:
                    """One probe in a FRESH page: isolates canary state and
                    contains navigation races / destroyed execution contexts so
                    one bad probe cannot poison the rest of the target."""
                    page = context.new_page()
                    page.route("**/*", _route)
                    try:
                        page.goto(url, wait_until="domcontentloaded")
                        try:
                            page.wait_for_load_state("networkidle", timeout=2000)
                        except PlaywrightTimeout:
                            pass
                        fired = bool(page.evaluate(f"() => Boolean({_CANARY_GLOBAL})"))
                        # Live element: a REAL DOM node carrying our marker —
                        # text-content reflections serialize as escaped text
                        # and must not count.
                        live = bool(
                            page.evaluate(
                                "() => Boolean(document.querySelector("
                                f"'[data-c=\"{token}\"]'))"
                            )
                        )
                        html = page.content()
                        return {
                            "navigated": True,
                            "canary_executed": fired,
                            "canary_present_live": live,
                            # Escaped form: marker visible only as inert text.
                            "canary_present_escaped": (not live and token in html),
                            "error": None,
                        }
                    finally:
                        try:
                            page.close()
                        except Exception:
                            pass

                for point, param, url in work:
                    wait = min_interval - (time.monotonic() - last_load)
                    if wait > 0:
                        time.sleep(wait)
                    item: dict = {
                        "injection_point": point,
                        "parameter": param,
                        "url": url,
                        "navigated": False,
                        "error": None,
                    }
                    try:
                        item.update(_attempt(url))
                    except Exception:
                        # Retry once on a brand-new page: fragment probes and
                        # app navigations intermittently destroy the execution
                        # context mid-evaluate ("Execution context was
                        # destroyed", goto timeouts); a clean retry separates
                        # that flake from a real verdict.
                        try:
                            item.update(_attempt(url))
                        except Exception as exc:
                            item["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                    last_load = time.monotonic()
                    results.append(item)
                context.close()
            finally:
                browser.close()
        return results

    @staticmethod
    def _target_url(ctx: CheckContext) -> str:
        t = ctx.target
        port = t.port or (443 if t.scheme == "https" else 80)
        netloc = t.hostname if port in (80, 443) else f"{t.hostname}:{port}"
        return urllib.parse.urlunsplit((t.scheme, netloc, t.path or "/", t.query or "", ""))

    @staticmethod
    def _inject_query(ctx: CheckContext, param: str, payload: str) -> str:
        t = ctx.target
        pairs = urllib.parse.parse_qsl(t.query or "", keep_blank_values=True)
        pairs = [(k, v) for k, v in pairs if k != param]
        pairs.append((param, payload))
        port = t.port or (443 if t.scheme == "https" else 80)
        netloc = t.hostname if port in (80, 443) else f"{t.hostname}:{port}"
        return urllib.parse.urlunsplit(
            (t.scheme, netloc, t.path or "/", urllib.parse.urlencode(pairs), "")
        )

    # ---------- verdict ----------

    def _verdict(self, ctx: CheckContext, item: dict, obs_id: str) -> Finding:
        point = item["injection_point"]
        param = item["parameter"] or "(fragment)"
        if item.get("error") or not item.get("navigated"):
            status = FindingStatus.inconclusive
            severity = None
            reason = "navigation_failed"
            rationale = f"Browser could not load the {point} probe for '{param}': {item.get('error', 'no navigation')}"
        elif item.get("canary_executed"):
            status = FindingStatus.confirmed
            severity = "high"
            reason = "payload_executed_in_browser"
            rationale = (
                f"XSS payload in {point} parameter '{param}' EXECUTED in a real "
                "browser: the execution canary fired after render. This is not a "
                "static reflection guess — the sink demonstrably ran."
            )
        elif item.get("canary_present_live"):
            status = FindingStatus.inconclusive
            severity = None
            reason = "injected_not_executed"
            rationale = (
                f"Payload in {point} parameter '{param}' rendered as live HTML but "
                "did not execute in this page context (browser may have sanitized "
                "the event path, or execution requires interaction)."
            )
        else:
            status = FindingStatus.rejected
            severity = None
            reason = "not_reflected_in_dom"
            rationale = (
                f"Payload in {point} parameter '{param}' did not appear as live "
                "markup in the rendered DOM."
            )
        return Finding(
            id=f"{ctx.run_id}-find-domxss-{uuid.uuid4().hex[:8]}",
            run_id=ctx.run_id,
            check=self.name,
            rule_id="dom_xss_execution",
            status=status,
            severity=severity,
            confidence=Confidence.high if status != FindingStatus.inconclusive else Confidence.medium,
            rationale=rationale,
            reason_code=reason,
            verification_predicate="canary_executed == True",
            references=["CWE-79", "OWASP-A03:2021"],
            target_origin=ctx.target.origin,
            stable_key=f"dom_xss_{point}_{param}",
            observation_ids=[obs_id],
            timestamp=ctx.current_iso_timestamp,
        )
