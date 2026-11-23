"""CSRF defense analysis: state-changing forms without anti-CSRF tokens.

Passive check: parses the already-fetched response HTML for <form> elements.
A form is flagged when ALL of the following hold:
  - method is POST (state-changing; GET forms are ignored by design)
  - no hidden input whose name matches a known anti-CSRF token pattern
    (csrf, xsrf, _token, authenticity_token, nonce, requestverificationtoken...)

This is a configuration weakness finding, not an exploit: no cross-origin
request is ever made. Per OWASP, absence of a synchronizer token on a POST
form is the primary CSRF precondition.

SAFETY & OPERATIONAL GUARANTEES:
- Fully passive: analyzes the response already fetched by the runner; sends
  ZERO additional requests and never submits a form.
- Disabled by default (checks.csrf.enabled).
- Evidence stores form action path and field NAMES only — never values.
"""

import re
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

_FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"([a-zA-Z-]+)\s*=\s*[\"']([^\"']*)[\"']")
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)

_TOKEN_NAME_PATTERNS = (
    "csrf", "xsrf", "_token", "authenticity_token", "nonce",
    "__requestverificationtoken", "anticsrf", "csrfmiddlewaretoken",
)


def _is_token_field(name: str) -> bool:
    lname = name.lower()
    return any(p in lname for p in _TOKEN_NAME_PATTERNS)


class CSRFCheck(Check):
    """Missing anti-CSRF token detection on POST forms.

    Kill-chain phase: delivery — configuration weakness observation, not an
    exploitation proof (no cross-origin submission is ever performed).
    """

    name: str = "csrf"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "csrf", None)
        if cfg is None or not getattr(cfg, "enabled", False):
            return CheckResult()

        resp = ctx.response
        if resp is None:
            return CheckResult()

        ct = resp.get_all("content-type")
        ct_raw = ct[0].split(";")[0].strip().lower() if ct else ""
        if ct_raw and ct_raw not in ("text/html", "application/xhtml+xml"):
            return CheckResult()

        body = resp.body.decode("utf-8", errors="replace")

        observations: list[Observation] = []
        findings: list[Finding] = []

        for form_match in _FORM_RE.finditer(body):
            form_tag = form_match.group(0)
            inner = form_match.group(1)

            tag_attrs = dict(
                (m.group(1).lower(), m.group(2)) for m in _ATTR_RE.finditer(form_tag[: form_tag.find(">") + 1])
            )
            method = tag_attrs.get("method", "get").strip().lower()
            if method != "post":
                continue
            action = tag_attrs.get("action", "") or ctx.target.path or "/"

            field_names: list[str] = []
            hidden_names: list[str] = []
            for input_tag in _INPUT_RE.finditer(inner):
                attrs = dict((m.group(1).lower(), m.group(2)) for m in _ATTR_RE.finditer(input_tag.group(0)))
                name = attrs.get("name", "")
                if not name:
                    continue
                field_names.append(name)
                if attrs.get("type", "").lower() == "hidden":
                    hidden_names.append(name)

            has_token = any(_is_token_field(n) for n in field_names)

            obs_id = f"{ctx.run_id}-obs-csrf-{uuid.uuid4().hex[:6]}"
            findings_id = f"{ctx.run_id}-find-csrf-{uuid.uuid4().hex[:6]}"
            stable_key = f"csrf_{action}"

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="csrf_form_analysis",
                evidence={
                    "form_action": action,
                    "method": "post",
                    "field_names": sorted(field_names),
                    "hidden_field_names": sorted(hidden_names),
                    "anti_csrf_token_present": has_token,
                },
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            if has_token:
                findings.append(
                    Finding(
                        id=findings_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"POST form at '{action}' carries an anti-CSRF token field; synchronizer "
                            "token defense is present."
                        ),
                        verification_predicate="anti_csrf_token_present == True",
                        observation_ids=[obs_id],
                        reason_code="csrf_token_present",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="csrf_token_missing",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=findings_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.medium,
                        confidence=Confidence.medium,
                        rationale=(
                            f"State-changing POST form at '{action}' has no anti-CSRF token field. "
                            "No cross-origin request was made; this is a defense-configuration finding. "
                            "Cookie SameSite attributes (see cookies check) determine residual risk. (CWE-352)"
                        ),
                        verification_predicate="anti_csrf_token_present == False",
                        observation_ids=[obs_id],
                        reason_code="csrf_token_missing",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="csrf_token_missing",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
