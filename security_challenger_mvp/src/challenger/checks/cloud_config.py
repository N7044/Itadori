"""Cloud configuration scanning: bucket exposure + cloud-metadata SSRF.

Two independent techniques, one check:

1. Bucket exposure (passive-ish): candidate bucket names derived from the
   target's domain are probed at the S3 and GCS XML listing endpoints via an
   injectable fetch (out-of-scope hosts, same pattern as the intel clients).
   A bucket that returns a listing is publicly readable — a confirmed data
   exposure. A bucket that exists but denies access is reported as
   inconclusive (name correlation is not ownership proof).

2. Cloud metadata SSRF (active): SSRF-candidate query parameters are sent
   the link-local metadata URL (169.254.169.254). If the response body
   contains cloud-metadata markers, the server made a request to the
   provider's metadata service and leaked it — confirmed SSRF with cloud
   context (instance identity, IAM credentials one hop away).
"""

from __future__ import annotations

import re
import urllib.parse
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

# Body markers that prove a response came from a cloud metadata service.
_METADATA_MARKERS = (
    "ami-id", "instance-id", "local-hostname", "iam/", "security-credentials",
    "computeMetadata", "metadata/flavor", "subscriptionId",
)

_S3_LISTABLE_RE = re.compile(r"<ListBucketResult", re.IGNORECASE)
_S3_DENIED_RE = re.compile(r"AccessDenied|AllAccessDisabled", re.IGNORECASE)
_S3_MISSING_RE = re.compile(r"NoSuchBucket", re.IGNORECASE)

_BUCKET_SUFFIXES = (
    "", "-assets", "-static", "-public", "-uploads", "-backup",
    "-backups", "-media", "-files", "-data",
)


def candidate_bucket_names(domain: str, extra_prefixes: list[str] | None = None) -> list[str]:
    """Derive candidate bucket names from an apex domain."""
    labels = [p for p in domain.split(".") if p]
    base = labels[0] if labels else domain
    joined = domain.replace(".", "-")
    stems = [base, joined]
    names: list[str] = []
    for stem in stems:
        for suffix in _BUCKET_SUFFIXES:
            candidate = f"{stem}{suffix}"
            if candidate not in names:
                names.append(candidate)
    for prefix in extra_prefixes or []:
        if prefix not in names:
            names.append(prefix)
    return names


def probe_bucket(name: str, fetch) -> dict:
    """Probe one bucket name at S3, then GCS. Returns a status dict."""
    endpoints = {
        "s3": f"https://{name}.s3.amazonaws.com/",
        "gcs": f"https://storage.googleapis.com/{name}/",
    }
    for provider, url in endpoints.items():
        try:
            data = fetch(url, {"User-Agent": "security-challenger-cloud/1.0"})
        except Exception:
            continue
        body = data if isinstance(data, str) else ""
        if _S3_LISTABLE_RE.search(body):
            return {"provider": provider, "url": url, "state": "listable"}
        if _S3_DENIED_RE.search(body):
            return {"provider": provider, "url": url, "state": "exists_private"}
        if _S3_MISSING_RE.search(body):
            return {"provider": provider, "url": url, "state": "missing"}
    return {"provider": None, "url": None, "state": "unknown"}


def _default_fetch(url: str, headers: dict[str, str]):
    """Live GET -> body text, tolerant of error statuses (bodies matter)."""
    import httpx

    try:
        resp = httpx.get(url, headers=headers, timeout=10.0, follow_redirects=True)
        return resp.text
    except Exception:
        return ""


class CloudConfigCheck:
    """Detect exposed cloud buckets and cloud-metadata SSRF."""

    name = "cloud_config"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "cloud_config", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        observations: list[Observation] = []
        findings: list[Finding] = []

        if getattr(cfg, "enumerate_buckets", False):
            self._run_buckets(ctx, cfg, observations, findings)
        if getattr(cfg, "probe_metadata", False):
            self._run_metadata(ctx, cfg, observations, findings)

        return CheckResult(observations=observations, findings=findings)

    # ---------- buckets ----------

    def _run_buckets(self, ctx, cfg, observations, findings) -> None:
        hostname = (ctx.target.hostname if ctx.target else "") or ""
        labels = [p for p in hostname.split(".") if p]
        if len(labels) < 2:
            return
        apex = ".".join(labels[-2:])
        extra = list(getattr(cfg, "bucket_prefixes", None) or [])
        candidates = candidate_bucket_names(apex, extra)[: int(getattr(cfg, "max_buckets", 24))]
        fetch = getattr(ctx, "cloud_fetch", None) or _default_fetch

        for name in candidates:
            result = probe_bucket(name, fetch)
            if result["state"] in ("missing", "unknown"):
                continue
            obs_id = f"{ctx.run_id}-obs-cloud-{uuid.uuid4().hex[:8]}"
            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    timestamp=ctx.current_iso_timestamp,
                    kind="cloud_bucket_probe",
                    evidence={
                        "bucket": name,
                        "provider": result["provider"],
                        "url": result["url"],
                        "state": result["state"],
                    },
                    body_truncated=False,
                )
            )
            if result["state"] == "listable":
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-cloud-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="cloud_bucket_public_listing",
                        status=FindingStatus.confirmed,
                        severity="high",
                        confidence=Confidence.medium,
                        rationale=(
                            f"Bucket '{name}' ({result['provider']}) allows anonymous "
                            f"listing at {result['url']}. Name correlates with the target "
                            f"domain '{apex}' — ownership should be confirmed with the "
                            "operator, but the bucket itself is publicly readable."
                        ),
                        reason_code="bucket_publicly_listable",
                        verification_predicate="listing_xml_returned == True",
                        references=["CWE-200", "OWASP-A05:2021", "CWE-284"],
                        target_origin=ctx.target.origin,
                        stable_key=f"cloud_bucket_{name}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            else:  # exists_private
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-cloud-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="cloud_bucket_public_listing",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.medium,
                        rationale=(
                            f"Bucket '{name}' ({result['provider']}) exists but denies "
                            "anonymous access. Name correlates with the target domain; "
                            "worth operator review (enumerate permissions from inside "
                            "the account, watch for takeover if deleted later)."
                        ),
                        reason_code="bucket_exists_private",
                        verification_predicate="access_denied_returned == True",
                        references=["CWE-200", "OWASP-A05:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"cloud_bucket_{name}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

    # ---------- metadata SSRF ----------

    def _run_metadata(self, ctx, cfg, observations, findings) -> None:
        if ctx.transport is None or not ctx.target:
            return
        params = list(getattr(cfg, "metadata_params", None) or [])
        if not params and ctx.target.query:
            params = [k for k, _ in urllib.parse.parse_qsl(ctx.target.query)]
        if not params:
            return

        metadata_url = "http://169.254.169.254/latest/meta-data/"
        base_qsl = (
            urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            if ctx.target.query else []
        )

        for param in params:
            probe_q = [(k, v) for k, v in base_qsl if k != param]
            probe_q.append((param, metadata_url))
            target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=ctx.target.path,
                query=urllib.parse.urlencode(probe_q),
            )
            try:
                resp = ctx.transport.request("GET", target)
            except Exception:
                continue
            body = resp.body.decode("utf-8", errors="replace")
            hits = [m for m in _METADATA_MARKERS if m in body]
            if not hits:
                continue

            obs_id = f"{ctx.run_id}-obs-cloudmeta-{uuid.uuid4().hex[:8]}"
            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    timestamp=ctx.current_iso_timestamp,
                    kind="cloud_metadata_probe",
                    evidence={
                        "parameter": param,
                        "metadata_url": metadata_url,
                        "status_code": resp.status_code,
                        "markers": hits,
                    },
                    body_truncated=True,
                )
            )
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-cloudmeta-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="cloud_metadata_ssrf",
                    status=FindingStatus.confirmed,
                    severity="critical",
                    confidence=Confidence.high,
                    rationale=(
                        f"Parameter '{param}' fetched the cloud metadata URL and the "
                        f"response contains metadata markers {hits[:3]} — SSRF reaching "
                        "the provider metadata service (instance identity; IAM "
                        "credentials are typically one path deeper)."
                    ),
                    reason_code="metadata_markers_in_response",
                    verification_predicate="metadata_markers_found == True",
                    references=["CWE-918", "OWASP-A10:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"cloud_metadata_{param}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
