from pathlib import Path
from typing import Any
import json
import jinja2
from pydantic import Field

from challenger.audit import AuditEvent
from challenger.check_coverage import CHECK_STATUS_LABELS, CHECK_STATUS_ORDER, coverage_from_report_parts
from challenger.config import StrictModel
from challenger.killchain import OUT_OF_SCOPE_PHASES, PHASE_ORDER, phase_for_check
from challenger.models import Finding, FindingStatus, Observation
from challenger.taxonomy import RULE_DEFINITIONS

MANDATORY_LIMITATIONS = [
    "HTTPS only; redirects not followed by default",
    "CORS preflight: evaluates OPTIONS probe with Access-Control-Request-Method: GET and Access-Control-Request-Headers: content-type; non-GET methods or custom headers not tested",
    "open-redirect probes candidate query parameters only; form/POST actions not tested",
    "TLS protocol-version and cipher evaluation reflects the negotiated handshake; exhaustive cipher-suite enumeration is not performed",
    "own-fixture tests only; real-world accuracy not measured",
    "Error-based detection by default. Boolean-pair and time-based blind injection run only when explicitly enabled (checks.sqli.boolean_pair_enabled / timing_probe_enabled). A rejected result is not evidence of safety.",
]


class PolicyBlock(StrictModel):
    target: str
    reason: str
    message: str


class ScanReport(StrictModel):
    run_id: str
    started_at: str
    finished_at: str
    tool_version: str = "0.1.0"
    trust_source: str = "system"
    targets_scanned: list[str]
    observations: list[Observation]
    findings: list[Finding]
    unsupported_checks: list[str]
    policy_blocks: list[PolicyBlock]
    audit_events: list[AuditEvent]
    limitations: list[str]
    config_summary: dict[str, Any]
    kill_chain: dict[str, Any] = Field(default_factory=dict)
    attack_surface: dict[str, Any] = Field(default_factory=dict)
    enrichment: dict[str, Any] | None = None  # threat-intel overlay (optional, post-scan)


_STATUS_VALUES = ("confirmed", "candidate", "rejected", "inconclusive", "error")


def _phase_value(item: Finding | Observation) -> str:
    phase = getattr(item, "kill_chain_phase", None)
    if phase is not None:
        return phase.value if hasattr(phase, "value") else str(phase)
    return phase_for_check(item.check).value


def _derived_kill_chain_phases(report: ScanReport) -> dict[str, dict[str, Any]]:
    phases: dict[str, dict[str, Any]] = {
        phase.value: {
            "checks_run": [],
            "checks_skipped": [],
            "findings": {status: 0 for status in _STATUS_VALUES},
        }
        for phase in PHASE_ORDER
    }
    for obs in report.observations:
        phase = _phase_value(obs)
        if phase in phases and obs.check not in phases[phase]["checks_run"]:
            phases[phase]["checks_run"].append(obs.check)
    for finding in report.findings:
        phase = _phase_value(finding)
        if phase not in phases:
            continue
        if finding.check not in phases[phase]["checks_run"]:
            phases[phase]["checks_run"].append(finding.check)
        status = finding.status.value if isinstance(finding.status, FindingStatus) else str(finding.status)
        if status in phases[phase]["findings"]:
            phases[phase]["findings"][status] += 1
    return phases


_TIMING_ONLY_RULES = frozenset({
    "cmdi_time_based",
    "sqli_time_based",
    "request_smuggling_desync",
})
_TIMING_ONLY_REASONS = frozenset({
    "cmdi_time_differential",
    "sqli_time_differential",
    "desync_timing_differential",
    "timing_differential",
})
_TIMING_ONLY_OBS_KINDS = frozenset({
    "cmdi_time_differential",
    "sqli_time_differential",
    "request_smuggling_desync",
})


def _is_timing_only_finding(
    finding: Finding,
    obs_by_id: dict[str, Observation] | None = None,
) -> bool:
    if (finding.rule_id or "") in _TIMING_ONLY_RULES:
        return True
    if (finding.reason_code or "") in _TIMING_ONLY_REASONS:
        return True
    if obs_by_id:
        for oid in finding.observation_ids:
            obs = obs_by_id.get(oid)
            if obs is not None and obs.kind in _TIMING_ONLY_OBS_KINDS:
                return True
    return False


def _is_serially_reverified(
    finding: Finding,
    obs_by_id: dict[str, Observation] | None = None,
) -> bool:
    rationale = (finding.rationale or "").lower()
    if "serial timing re-verification" in rationale or "serially re-verified" in rationale:
        return True
    if obs_by_id:
        for oid in finding.observation_ids:
            obs = obs_by_id.get(oid)
            if obs is not None and isinstance(obs.evidence, dict) and obs.evidence.get("serial_reverified") is True:
                return True
    return False


def is_exploitable_by_anyone(
    finding: Finding,
    obs_by_id: dict[str, Observation] | None = None,
) -> bool:
    """Derived flag (never stored in fingerprint): unauthenticated confirmed high/critical non-timing issue."""
    status_val = finding.status.value if hasattr(finding.status, "value") else str(finding.status)
    if status_val != "confirmed":
        return False
    if finding.auth_context != "unauthenticated":
        return False
    sev_val = (
        finding.severity.value
        if hasattr(finding.severity, "value")
        else (str(finding.severity) if finding.severity else "")
    ).lower()
    if sev_val not in ("high", "critical"):
        return False
    if _is_timing_only_finding(finding, obs_by_id) and not _is_serially_reverified(finding, obs_by_id):
        return False
    return True


def is_known_vulnerable_version_candidate(finding: Finding) -> bool:
    """True for unverified candidate findings promoted from exact CPE+version matches."""
    status_val = finding.status.value if hasattr(finding.status, "value") else str(finding.status)
    return status_val == "candidate" and finding.reason_code == "known_vulnerable_version_candidate"


def _finding_chain_ids(finding: Finding, attack_chains: list[dict[str, Any]]) -> list[str]:
    """Return chain IDs whose steps reference this finding by ID."""
    chain_ids: list[str] = []
    for chain in attack_chains:
        cid = chain.get("chain_id")
        if not cid:
            continue
        for step in chain.get("steps") or []:
            if finding.id in (step.get("finding_ids") or []):
                chain_ids.append(str(cid))
                break
    return chain_ids


def _enrichment_payload(report: ScanReport) -> dict[str, Any] | None:
    """Return enrichment dict tagged explicitly as advisory intelligence, or None if absent."""
    if not report.enrichment:
        return None
    payload = dict(report.enrichment)
    payload["advisory_only"] = True
    payload.setdefault("label", "Advisory threat intelligence — not verified findings")
    return payload


def _report_kill_chain(report: ScanReport) -> dict[str, Any]:
    kill_chain = report.kill_chain or {}
    attack_chains = kill_chain.get("attack_chains")
    if attack_chains is None:
        from challenger.analysis.chains import build_attack_chains

        attack_chains = build_attack_chains(report.findings, report.observations)
    return {
        "max_phase": kill_chain.get("max_phase") or report.config_summary.get("kill_chain_max_phase", "not_recorded"),
        "out_of_scope_phases": kill_chain.get("out_of_scope_phases") or list(OUT_OF_SCOPE_PHASES),
        "phases": kill_chain.get("phases") or _derived_kill_chain_phases(report),
        "attack_chains": attack_chains,
    }


def _report_check_coverage(report: ScanReport) -> dict[str, Any]:
    cov = coverage_from_report_parts(
        config_summary=report.config_summary,
        kill_chain=report.kill_chain,
        findings=report.findings,
        observations=report.observations,
    )
    groups: list[dict[str, Any]] = []
    entries = cov.get("checks") or []
    counts = cov.get("counts") or {}
    for status_key in CHECK_STATUS_ORDER:
        items = [c for c in entries if c.get("status") == status_key]
        groups.append(
            {
                "key": status_key,
                "label": CHECK_STATUS_LABELS[status_key],
                "count": counts.get(status_key, len(items)),
                "items": items,
            }
        )
    return {
        "counts": counts,
        "checks": entries,
        "groups": groups,
    }


def _report_warnings(report: ScanReport) -> list[dict[str, Any]]:
    raw = (report.config_summary or {}).get("warnings")
    if isinstance(raw, list):
        return [w for w in raw if isinstance(w, dict)]
    return []


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report - {{ report.run_id }}</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 24px; background: #f8f9fa; color: #212529; }
        .container { max-width: 1000px; margin: 0 auto; background: #fff; padding: 32px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        h1, h2, h3 { color: #1a202c; }
        .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 24px; }
        .meta-card { background: #f1f5f9; padding: 12px; border-radius: 6px; }
        .meta-card strong { display: block; font-size: 12px; text-transform: uppercase; color: #64748b; }
        .badge { display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; text-transform: uppercase; }
        .badge-confirmed { background: #fee2e2; color: #991b1b; }
        .badge-candidate { background: #e0f2fe; color: #075985; }
        .badge-rejected { background: #dcfce7; color: #166534; }
        .badge-inconclusive { background: #f3e8ff; color: #6b21a8; }
        .badge-error { background: #fef3c7; color: #92400e; }
        .badge-sev-critical, .badge-sev-high { background: #ef4444; color: #fff; }
        .badge-sev-medium { background: #f97316; color: #fff; }
        .badge-sev-low { background: #eab308; color: #fff; }
        .badge-sev-informational { background: #3b82f6; color: #fff; }
        .finding-card { border: 1px solid #e2e8f0; border-radius: 6px; padding: 16px; margin-bottom: 16px; }
        .finding-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
        .rationale { font-size: 15px; margin: 8px 0; }
        .detail-row { font-size: 13px; color: #475569; margin: 4px 0; }
        .evidence-box { background: #f8fafc; border: 1px solid #cbd5e1; padding: 8px; border-radius: 4px; font-family: monospace; font-size: 12px; overflow-x: auto; white-space: pre-wrap; margin-top: 8px; }
        .disclaimer-banner { background: #eff6ff; border-left: 4px solid #2563eb; padding: 12px 16px; margin: 20px 0; font-size: 14px; color: #1e40af; }
        .limitations-list { background: #fffbeb; border: 1px solid #fef3c7; border-radius: 6px; padding: 16px 24px; color: #92400e; }
    </style>
</head>
<body>
<div class="container">
    <h1>Security Assessment Report</h1>
    {% if benchmark_label %}
    <div class="disclaimer-banner">
        <strong>Benchmark Validation Notice:</strong> {{ benchmark_label }}
    </div>
    {% endif %}

    <div class="meta-grid">
        <div class="meta-card"><strong>Run ID</strong> {{ report.run_id }}</div>
        <div class="meta-card"><strong>Tool Version</strong> {{ report.tool_version }}</div>
        <div class="meta-card"><strong>Trust Source</strong> {{ report.trust_source }}</div>
        <div class="meta-card"><strong>Started</strong> {{ report.started_at }}</div>
        <div class="meta-card"><strong>Finished</strong> {{ report.finished_at }}</div>
    </div>

    <h2>Exploitable by Anyone ({{ exploitable_by_anyone | length }})</h2>
    <div class="detail-row"><em>Confirmed unauthenticated High/Critical findings (excluding unverified timing-only signals).</em></div>
    {% if not exploitable_by_anyone %}
    <div class="detail-row">None confirmed.</div>
    {% else %}
    {% for f in exploitable_by_anyone %}
    <div class="finding-card">
        <div class="finding-header">
            <span><strong>{{ f.check }}</strong> &middot; <code>{{ f.rule_id or f.check }}</code></span>
            <span class="badge badge-sev-{{ f.severity.value if hasattr(f.severity, 'value') else f.severity }}">{{ f.severity.value if hasattr(f.severity, 'value') else f.severity }}</span>
        </div>
        <div class="rationale">{{ f.rationale }}</div>
        <div class="detail-row"><strong>Target:</strong> <code>{{ f.target_url or f.target_origin or '-' }}</code> | <strong>Auth:</strong> <code>{{ f.auth_context }}</code></div>
    </div>
    {% endfor %}
    {% endif %}

    <h2>Known-vulnerable components (unverified) ({{ known_vuln_candidates | length }})</h2>
    <div class="detail-row"><em>Version-inferred candidate findings from CPE matches; versions may be backported or spoofed and are never mixed into Exploitable by Anyone.</em></div>
    {% if not known_vuln_candidates %}
    <div class="detail-row">None identified.</div>
    {% else %}
    {% for f in known_vuln_candidates %}
    <div class="finding-card">
        <div class="finding-header">
            <span><strong>{{ f.check }}</strong> &middot; <code>{{ f.rule_id or f.check }}</code></span>
            <span class="badge badge-candidate">candidate (unverified)</span>
        </div>
        <div class="rationale">{{ f.rationale }}</div>
        <div class="detail-row"><strong>Target:</strong> <code>{{ f.target_url or f.target_origin or '-' }}</code></div>
    </div>
    {% endfor %}
    {% endif %}

    <h2>Targets Scanned</h2>
    <ul>
        {% for target in report.targets_scanned %}
        <li><code>{{ target }}</code></li>
        {% endfor %}
    </ul>

    <h2>Kill Chain Flow</h2>
    <div class="detail-row"><strong>Max Executed Phase:</strong> <code>{{ kill_chain.get('max_phase', 'not_recorded') }}</code></div>
    {% if kill_chain.get('out_of_scope_phases') %}
    <div class="detail-row"><strong>Hard Stop Boundary:</strong> {{ kill_chain.get('out_of_scope_phases', []) | join(', ') }}</div>
    {% endif %}
    {% for phase, data in kill_chain.get('phases', {}).items() %}
    <div class="detail-row">
        <strong>{{ phase.replace('_', ' ') | title }}:</strong>
        {{ data.get('checks_run', []) | length }} run,
        {{ data.get('checks_skipped', []) | length }} skipped
        {% if data.get('checks_run') %} — ran: {{ data.get('checks_run', []) | join(', ') }}{% endif %}
        {% if data.get('checks_skipped') %} — gated: {{ data.get('checks_skipped', []) | join(', ') }}{% endif %}
    </div>
    {% endfor %}

    <h2>Check Coverage</h2>
    <div class="detail-row">
        {% for grp in check_coverage.get('groups', []) %}
        <strong>{{ grp.label }}:</strong> {{ grp.count }}{% if not loop.last %} &middot; {% endif %}
        {% endfor %}
    </div>
    {% for grp in check_coverage.get('groups', []) %}
    {% if grp['items'] %}
    <div class="detail-row">
        <strong>{{ grp.label }} ({{ grp.count }}):</strong>
        {% if grp['key'] == 'needs_setup' %}
        <ul>
            {% for item in grp['items'] %}
            <li><code>{{ item.check }}</code>{% if item.detail %} &mdash; {{ item.detail }}{% endif %}{% if item.setup_hint %} (<strong>Setup:</strong> {{ item.setup_hint }}){% endif %}</li>
            {% endfor %}
        </ul>
        {% else %}
        {{ grp['items'] | map(attribute='check') | join(', ') }}
        {% endif %}
    </div>
    {% endif %}
    {% endfor %}

    {% if kill_chain.get('attack_chains') %}
    <h2>Demonstrated Attack Chains ({{ kill_chain.get('attack_chains') | length }})</h2>
    {% for chain in kill_chain.get('attack_chains', []) %}
    <div class="finding">
        <div class="finding-header">
            <span class="sev-{{ chain.get('severity', 'medium') | lower }}">[{{ chain.get('severity', 'medium') | upper }}]</span>
            {{ chain.get('name', chain.get('chain_id', 'Attack Chain')) }}
            <small><code>{{ chain.get('chain_id', '') }}</code></small>
        </div>
        <div class="detail-row">{{ chain.get('narrative', '') }}</div>
        {% if chain.get('steps') %}
        <div class="detail-row"><strong>Steps ({{ chain.get('step_count', chain.get('steps', []) | length) }}):</strong>
            {% for step in chain.get('steps', []) %}
            <code>{{ step.get('step', '') }}</code> ({{ (step.get('finding_ids') or step.get('rule_ids') or []) | join(', ') }}){% if not loop.last %} &rarr; {% endif %}
            {% endfor %}
        </div>
        {% endif %}
    </div>
    {% endfor %}
    {% endif %}

    {% if enrichment %}
    <h2>Threat Intelligence Overlay <small>(Advisory Intelligence &mdash; Not Verified Findings)</small></h2>
    <div class="detail-row"><em>Advisory threat-intel overlay from CPE/CVE/KEV/EPSS lookup; items below are intelligence cues, not verified findings.</em></div>
    {% if enrichment.get('kev_hits') %}
    <div class="detail-row"><strong>CISA KEV Hits:</strong> {{ enrichment.get('kev_hits', []) | join(', ') }}</div>
    {% endif %}
    {% for tex in enrichment.get('tech_exposures', []) %}
    <div class="finding">
        <div class="finding-header">
            {{ tex.get('tech_name', 'Technology') }} {{ tex.get('version', '') }}
            {% if tex.get('match_method') %}<small>({{ tex.get('match_method') }})</small>{% endif %}
        </div>
        {% if tex.get('cpe') %}<div class="detail-row"><strong>CPE:</strong> <code>{{ tex.get('cpe') }}</code></div>{% endif %}
        {% for cve in tex.get('cves', []) %}
        <div class="detail-row">
            <code>{{ cve.get('cve_id') }}</code>
            — CVSS: {{ cve.get('cvss_score', '-') }} ({{ cve.get('cvss_severity', '-') }})
            | EPSS: {{ cve.get('epss_score', '-') }}
            {% if cve.get('in_kev') %} | <strong>IN KEV</strong>{% endif %}
        </div>
        {% endfor %}
    </div>
    {% endfor %}
    {% if enrichment.get('finding_enrichments') %}
    <div class="detail-row"><strong>Finding Priority Overlays:</strong></div>
    <ul>
        {% for fe in enrichment.get('finding_enrichments', []) %}
        <li><code>{{ fe.get('rule_id', '-') }}</code>: priority <strong>{{ fe.get('priority', '-') }}</strong> (SLA {{ fe.get('sla_hours', '-') }}h){% if fe.get('in_kev') %} — IN KEV{% endif %}{% if fe.get('related_cves') %} — CVEs: {{ fe.get('related_cves', []) | join(', ') }}{% endif %}</li>
        {% endfor %}
    </ul>
    {% endif %}
    {% endif %}

    <h2>Findings by Status</h2>
    {% for status, findings in findings_by_status.items() %}
    <h3>{{ status|capitalize }} ({{ findings|length }})</h3>
    {% if not findings %}
    <p style="color: #64748b; font-style: italic;">No {{ status }} findings recorded.</p>
    {% endif %}
    {% for f in findings %}
    <div class="finding-card">
        <div class="finding-header">
            <div>
                <span class="badge badge-{{ status }}">{{ status }}</span>
                {% if f.severity %}
                <span class="badge badge-sev-{{ f.severity }}">{{ f.severity }}</span>
                {% endif %}
                <strong>[{{ f.check }}]</strong>
            </div>
            <div style="font-size: 12px; color: #64748b;">Confidence: {{ f.confidence }}</div>
        </div>
        <div class="rationale">{{ f.rationale }}</div>
        {% if f.fingerprint %}
        <div class="detail-row"><strong>Fingerprint:</strong> <code>{{ f.fingerprint }}</code></div>
        {% endif %}
        {% if f.reason_code %}
        <div class="detail-row"><strong>Reason Code:</strong> <code>{{ f.reason_code }}</code></div>
        {% endif %}
        <div class="detail-row"><strong>Kill Chain Phase:</strong> <code>{{ f.kill_chain_phase.value if f.kill_chain_phase else 'unassigned' }}</code></div>
        {% if f.auth_context %}
        <div class="detail-row"><strong>Auth Context:</strong> <code>{{ f.auth_context }}</code></div>
        {% endif %}
        {% if f.references %}
        <div class="detail-row">
            <strong>Taxonomy:</strong>
            {% if f.references is mapping %}
                CWE: {{ f.references.cwe_ids | join(', ') }} | OWASP: {{ f.references.owasp_2021 | join(', ') }}
            {% elif f.references is iterable and not f.references is string %}
                {{ f.references | join(', ') }}
            {% else %}
                {{ f.references }}
            {% endif %}
        </div>
        {% endif %}
        <div class="detail-row"><strong>Verification Predicate:</strong> <code>{{ f.verification_predicate }}</code></div>
        <div class="detail-row"><strong>Observation IDs:</strong> {{ f.observation_ids | join(', ') }}</div>
    </div>
    {% endfor %}
    {% endfor %}

    <h2>Observations &amp; Evidence</h2>
    {% for obs in report.observations %}
    <div class="finding-card">
        <div><strong>{{ obs.id }}</strong> (Check: <code>{{ obs.check }}</code>, Kind: <code>{{ obs.kind }}</code>)</div>
        <div class="detail-row">Timestamp: {{ obs.timestamp }} | Body Truncated: {{ obs.body_truncated }}</div>
        <div class="evidence-box">{{ observations_evidence_json.get(obs.id, '{}') }}</div>
    </div>
    {% endfor %}

    {% if report.policy_blocks %}
    <h2>Policy Blocks</h2>
    <ul>
        {% for pb in report.policy_blocks %}
        <li><strong>{{ pb.target }}</strong>: {{ pb.reason }} - {{ pb.message }}</li>
        {% endfor %}
    </ul>
    {% endif %}

    {% if report_warnings %}
    <h2>Scan Warnings ({{ report_warnings | length }})</h2>
    <ul>
        {% for w in report_warnings %}
        <li><code>{{ w.get('error_class', 'Warning') }}</code> &mdash; <code>{{ w.get('url', '-') }}</code>{% if w.get('message') %}: {{ w.get('message') }}{% endif %}</li>
        {% endfor %}
    </ul>
    {% endif %}

    <h2>Mandatory Limitations</h2>
    <div class="limitations-list">
        <ul>
            {% for lim in report.limitations %}
            <li>{{ lim }}</li>
            {% endfor %}
        </ul>
    </div>
</div>
</body>
</html>
"""


def render_html(report: ScanReport, *, benchmark_label: str | None = None) -> str:
    """Render ScanReport into HTML using Jinja2 with autoescaping strictly enabled."""
    env = jinja2.Environment(
        autoescape=jinja2.select_autoescape(["html", "xml"]),
        undefined=jinja2.StrictUndefined,
    )
    template = env.from_string(HTML_TEMPLATE)

    statuses = ["confirmed", "candidate", "inconclusive", "rejected", "error"]
    findings_by_status = {s: [] for s in statuses}
    for f in report.findings:
        s_val = f.status.value if hasattr(f.status, "value") else str(f.status)
        if s_val in findings_by_status:
            findings_by_status[s_val].append(f)
        else:
            findings_by_status.setdefault(s_val, []).append(f)

    obs_evidence_json = {
        obs.id: json.dumps(obs.evidence, indent=2, sort_keys=True)
        for obs in report.observations
    }

    effective_label = benchmark_label or report.config_summary.get("benchmark_label")
    kill_chain = _report_kill_chain(report)
    check_coverage = _report_check_coverage(report)
    report_warnings = _report_warnings(report)
    enrichment = _enrichment_payload(report)
    obs_map = {o.id: o for o in report.observations}
    exploitable_by_anyone = [f for f in report.findings if is_exploitable_by_anyone(f, obs_by_id=obs_map)]
    known_vuln_candidates = [f for f in report.findings if is_known_vulnerable_version_candidate(f)]

    return template.render(
        report=report,
        findings_by_status=findings_by_status,
        observations_evidence_json=obs_evidence_json,
        benchmark_label=effective_label,
        kill_chain=kill_chain,
        check_coverage=check_coverage,
        report_warnings=report_warnings,
        enrichment=enrichment,
        exploitable_by_anyone=exploitable_by_anyone,
        known_vuln_candidates=known_vuln_candidates,
        hasattr=hasattr,
    )


def write_json(report: ScanReport, path: Path, storage_directory: Path | None = None) -> Path:
    """Serialize ScanReport to JSON, enforcing storage directory boundaries."""
    resolved_path = path.resolve()
    base_dir = (
        storage_directory
        or Path(report.config_summary.get("storage_directory", "./data"))
    ).resolve()

    if resolved_path == base_dir or base_dir not in resolved_path.parents:
        raise ValueError(
            f"Directory traversal rejected: target path '{resolved_path}' must be inside storage directory '{base_dir}'"
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    report_dict = report.model_dump(mode="json")
    json_str = json.dumps(report_dict, indent=2, sort_keys=True)
    resolved_path.write_text(json_str, encoding="utf-8")
    return resolved_path


def write_html(
    report: ScanReport,
    path: Path,
    storage_directory: Path | None = None,
    *,
    benchmark_label: str | None = None,
) -> Path:
    """Render ScanReport to HTML and write to disk, enforcing storage directory boundaries."""
    resolved_path = path.resolve()
    base_dir = (
        storage_directory
        or Path(report.config_summary.get("storage_directory", "./data"))
    ).resolve()

    if resolved_path == base_dir or base_dir not in resolved_path.parents:
        raise ValueError(
            f"Directory traversal rejected: target path '{resolved_path}' must be inside storage directory '{base_dir}'"
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = render_html(report, benchmark_label=benchmark_label)
    resolved_path.write_text(html_content, encoding="utf-8")
    return resolved_path


def render_sarif(report: ScanReport) -> dict[str, Any]:
    """Render ScanReport into SARIF 2.1.0 compliant JSON object.

    Rules reflect RULE_DEFINITIONS from challenger.taxonomy.
    Results contain ONLY confirmed findings. Inconclusive and error findings
    are captured in run properties to adhere strictly to SARIF semantics.
    Levels are mapped honestly: high/critical -> error, medium -> warning, low/informational -> note.
    partialFingerprints contains the primary finding fingerprint.
    """
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "informational": "note",
    }

    driver_rules: list[dict[str, Any]] = []
    known_rule_ids: set[str] = set()

    for r in RULE_DEFINITIONS.values():
        driver_rules.append(
            {
                "id": r.rule_id,
                "name": getattr(r, "display_name", None) or r.name or r.rule_id,
                "shortDescription": {"text": r.name},
                "fullDescription": {"text": r.short_description},
                "defaultConfiguration": {"level": r.default_level},
                "helpUri": "https://github.com/security-challenger",
                "properties": {
                    "tags": list(r.references),
                },
            }
        )
        known_rule_ids.add(r.rule_id)

    # Ensure any custom rule id in findings is declared in driver rules
    for f in report.findings:
        rid = f.rule_id or f.check
        if rid and rid not in known_rule_ids:
            driver_rules.append(
                {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": f"Security check rule: {rid}"},
                    "fullDescription": {"text": f"Rule {rid} evaluated by {f.check} check"},
                    "defaultConfiguration": {"level": "warning"},
                    "properties": {"tags": []},
                }
            )
            known_rule_ids.add(rid)

    results: list[dict[str, Any]] = []
    inconclusive_findings: list[dict[str, Any]] = []
    error_findings: list[dict[str, Any]] = []
    kill_chain = _report_kill_chain(report)
    attack_chains = kill_chain.get("attack_chains") or []
    check_coverage = _report_check_coverage(report)
    enrichment = _enrichment_payload(report)
    obs_map = {o.id: o for o in report.observations}

    for f in report.findings:
        s_val = f.status.value if hasattr(f.status, "value") else str(f.status)
        if s_val == "confirmed":
            sev_str = f.severity.value if hasattr(f.severity, "value") else str(f.severity) if f.severity else "medium"
            sarif_level = level_map.get(sev_str.lower(), "warning")

            loc_uri = f.target_origin
            if not loc_uri and report.targets_scanned:
                loc_uri = report.targets_scanned[0]
            if not loc_uri:
                loc_uri = "https://target.invalid"

            res_entry: dict[str, Any] = {
                "ruleId": f.rule_id or f.check,
                "level": sarif_level,
                "message": {"text": f.rationale},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": loc_uri,
                            }
                        }
                    }
                ],
                "properties": {
                    "finding_id": f.id,
                    "check": f.check,
                    "confidence": f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence),
                    "kill_chain_phase": f.kill_chain_phase.value if hasattr(f.kill_chain_phase, "value") else f.kill_chain_phase,
                    "auth_context": f.auth_context,
                    "exploitable_by_anyone": is_exploitable_by_anyone(f, obs_by_id=obs_map),
                    "reason_code": f.reason_code,
                    "verification_predicate": f.verification_predicate,
                    "attack_chain_ids": _finding_chain_ids(f, attack_chains),
                },
            }
            if f.fingerprint:
                res_entry["partialFingerprints"] = {
                    "primary": f.fingerprint,
                }
            results.append(res_entry)
        elif s_val == "inconclusive":
            inconclusive_findings.append(
                {
                    "id": f.id,
                    "check": f.check,
                    "rule_id": f.rule_id,
                    "reason_code": f.reason_code,
                    "rationale": f.rationale,
                }
            )
        elif s_val == "error":
            error_findings.append(
                {
                    "id": f.id,
                    "check": f.check,
                    "rule_id": f.rule_id,
                    "reason_code": f.reason_code,
                    "rationale": f.rationale,
                }
            )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecurityChallenger",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/security-challenger",
                        "rules": driver_rules,
                    }
                },
                "results": results,
                "properties": {
                    "run_id": report.run_id,
                    "trust_source": report.trust_source,
                    "inconclusive_count": len(inconclusive_findings),
                    "error_count": len(error_findings),
                    "inconclusive_findings": inconclusive_findings,
                    "error_findings": error_findings,
                    "attack_chains": attack_chains,
                    "warnings": _report_warnings(report),
                    "check_coverage": {
                        "counts": check_coverage["counts"],
                        "checks": check_coverage["checks"],
                    },
                    "intelligence_enrichment": enrichment,
                },
            }
        ],
    }


def write_sarif(report: ScanReport, path: Path, storage_directory: Path | None = None) -> Path:
    """Serialize ScanReport to SARIF 2.1.0 JSON, enforcing storage directory boundaries."""
    resolved_path = path.resolve()
    base_dir = (
        storage_directory
        or Path(report.config_summary.get("storage_directory", "./data"))
    ).resolve()

    if resolved_path == base_dir or base_dir not in resolved_path.parents:
        raise ValueError(
            f"Directory traversal rejected: target path '{resolved_path}' must be inside storage directory '{base_dir}'"
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_dict = render_sarif(report)
    json_str = json.dumps(sarif_dict, indent=2, sort_keys=True)
    resolved_path.write_text(json_str, encoding="utf-8")
    return resolved_path


def _safe_text(val: Any) -> str:
    """Safely XML-escape target-controlled values for ReportLab flowables."""
    import xml.sax.saxutils
    if val is None:
        return ""
    text = str(val)
    return xml.sax.saxutils.escape(text, entities={'"': "&quot;", "'": "&apos;"})


def write_pdf(
    report: ScanReport,
    path: Path,
    storage_directory: Path | None = None,
    benchmark_label: str | None = None,
) -> Path:
    """Serialize ScanReport to PDF using ReportLab with strict XML escaping of all target content."""
    resolved_path = path.resolve()
    base_dir = (
        storage_directory
        or Path(report.config_summary.get("storage_directory", "./data"))
    ).resolve()

    if resolved_path == base_dir or base_dir not in resolved_path.parents:
        raise ValueError(
            f"Directory traversal rejected: target path '{resolved_path}' must be inside storage directory '{base_dir}'"
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import (
        HRFlowable,
        KeepTogether,
        Paragraph,
        Preformatted,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    doc = SimpleDocTemplate(
        str(resolved_path),
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#1a202c"),
        alignment=0,
    )
    h2_style = ParagraphStyle(
        "ReportH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#2d3748"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#2d3748"),
    )
    code_style = ParagraphStyle(
        "ReportCode",
        parent=styles["Code"],
        fontSize=8,
        leading=10,
        fontName="Courier",
        textColor=colors.HexColor("#1a202c"),
    )
    callout_style = ParagraphStyle(
        "ReportCallout",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#78350f"),
        backColor=colors.HexColor("#fef3c7"),
        borderColor=colors.HexColor("#f59e0b"),
        borderWidth=1,
        borderPadding=6,
        spaceBefore=6,
        spaceAfter=6,
    )

    story: list[Any] = []

    # Title
    story.append(Paragraph("Security Assessment Report", title_style))
    story.append(Spacer(1, 8))

    # Benchmark notice if present
    if benchmark_label:
        story.append(Paragraph(f"<b>Benchmark Notice:</b> {_safe_text(benchmark_label)}", callout_style))
        story.append(Spacer(1, 8))

    # Metadata table
    meta_data = [
        [
            Paragraph(f"<b>Run ID:</b> {_safe_text(report.run_id)}", body_style),
            Paragraph(f"<b>Started:</b> {_safe_text(report.started_at)}", body_style),
        ],
        [
            Paragraph(f"<b>Tool Version:</b> {_safe_text(report.tool_version)}", body_style),
            Paragraph(f"<b>Finished:</b> {_safe_text(report.finished_at)}", body_style),
        ],
        [
            Paragraph(f"<b>Trust Source:</b> {_safe_text(report.trust_source)}", body_style),
            Paragraph(f"<b>Targets:</b> {_safe_text(len(report.targets_scanned))}", body_style),
        ],
    ]
    meta_table = Table(meta_data, colWidths=[270, 270])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # Executive Summary / Findings by Status
    status_counts: dict[str, int] = {
        "confirmed": 0,
        "candidate": 0,
        "rejected": 0,
        "inconclusive": 0,
        "error": 0,
    }
    for f in report.findings:
        s_val = f.status.value if hasattr(f.status, "value") else str(f.status)
        if s_val in status_counts:
            status_counts[s_val] += 1

    summary_data = [
        [
            Paragraph("<b>Status</b>", body_style),
            Paragraph("<b>Count</b>", body_style),
            Paragraph("<b>Status</b>", body_style),
            Paragraph("<b>Count</b>", body_style),
        ],
        [
            Paragraph("<font color='#b91c1c'><b>Confirmed</b></font>", body_style),
            Paragraph(str(status_counts["confirmed"]), body_style),
            Paragraph("<font color='#6b21a8'><b>Inconclusive</b></font>", body_style),
            Paragraph(str(status_counts["inconclusive"]), body_style),
        ],
        [
            Paragraph("<font color='#0369a1'><b>Candidate</b></font>", body_style),
            Paragraph(str(status_counts["candidate"]), body_style),
            Paragraph("<font color='#b45309'><b>Error</b></font>", body_style),
            Paragraph(str(status_counts["error"]), body_style),
        ],
        [
            Paragraph("<font color='#15803d'><b>Rejected</b></font>", body_style),
            Paragraph(str(status_counts["rejected"]), body_style),
            Paragraph("<b>Total Findings</b>", body_style),
            Paragraph(str(len(report.findings)), body_style),
        ],
    ]
    summary_table = Table(summary_data, colWidths=[135, 135, 135, 135])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(Paragraph("Findings Summary", h2_style))
    story.append(summary_table)
    story.append(Spacer(1, 10))

    obs_map = {o.id: o for o in report.observations}
    exploitable_by_anyone = [f for f in report.findings if is_exploitable_by_anyone(f, obs_by_id=obs_map)]
    known_vuln_candidates = [f for f in report.findings if is_known_vulnerable_version_candidate(f)]

    story.append(Paragraph(f"Exploitable by Anyone ({len(exploitable_by_anyone)})", h2_style))
    if not exploitable_by_anyone:
        story.append(Paragraph("None confirmed.", body_style))
    else:
        for f in exploitable_by_anyone:
            sev_val = f.severity.value if hasattr(f.severity, "value") else str(f.severity or "high")
            story.append(
                Paragraph(
                    f"<b>[{_safe_text(sev_val.upper())}]</b> <code>{_safe_text(f.rule_id or f.check)}</code> "
                    f"({_safe_text(f.target_url or f.target_origin or '-')}, auth={_safe_text(str(f.auth_context))}): "
                    f"{_safe_text(f.rationale)}",
                    body_style,
                )
            )
    story.append(Spacer(1, 8))

    story.append(Paragraph(f"Known-vulnerable components (unverified) ({len(known_vuln_candidates)})", h2_style))
    if not known_vuln_candidates:
        story.append(Paragraph("None identified.", body_style))
    else:
        for f in known_vuln_candidates:
            story.append(
                Paragraph(
                    f"<b>[CANDIDATE - UNVERIFIED]</b> <code>{_safe_text(f.rule_id or f.check)}</code> "
                    f"({_safe_text(f.target_url or f.target_origin or '-')}): {_safe_text(f.rationale)}",
                    body_style,
                )
            )
    story.append(Spacer(1, 10))

    # Targets Scanned
    story.append(Paragraph("Targets Scanned", h2_style))
    targets_text = "<br/>".join(_safe_text(t) for t in report.targets_scanned) or "None"
    story.append(Paragraph(targets_text, body_style))
    story.append(Spacer(1, 10))

    # Check Coverage
    check_coverage = _report_check_coverage(report)
    story.append(Paragraph("Check Coverage", h2_style))
    summary_parts = " | ".join(
        f"<b>{_safe_text(grp['label'])}:</b> {grp['count']}"
        for grp in check_coverage.get("groups", [])
    )
    story.append(Paragraph(summary_parts, body_style))
    for grp in check_coverage.get("groups", []):
        items = grp.get("items") or []
        if not items:
            continue
        if grp["key"] == "needs_setup":
            story.append(Paragraph(f"<b>{_safe_text(grp['label'])} ({grp['count']}):</b>", body_style))
            for item in items:
                hint = f" (Setup: {_safe_text(item['setup_hint'])})" if item.get("setup_hint") else ""
                detail = f" - {_safe_text(item['detail'])}" if item.get("detail") else ""
                story.append(Paragraph(f"- <code>{_safe_text(item['check'])}</code>{detail}{hint}", body_style))
        else:
            names = ", ".join(_safe_text(item["check"]) for item in items)
            story.append(Paragraph(f"<b>{_safe_text(grp['label'])} ({grp['count']}):</b> {names}", body_style))
    story.append(Spacer(1, 10))

    # Demonstrated Attack Chains
    kill_chain = _report_kill_chain(report)
    attack_chains = kill_chain.get("attack_chains") or []
    if attack_chains:
        story.append(Paragraph(f"Demonstrated Attack Chains ({len(attack_chains)})", h2_style))
        for chain in attack_chains:
            sev_val = str(chain.get("severity") or "medium").upper()
            cname = chain.get("name") or chain.get("chain_id") or "Attack Chain"
            cid = chain.get("chain_id") or ""
            story.append(
                Paragraph(
                    f"<b>[{_safe_text(sev_val)}] {_safe_text(cname)}</b> (<code>{_safe_text(cid)}</code>)",
                    body_style,
                )
            )
            if chain.get("narrative"):
                story.append(Paragraph(_safe_text(str(chain["narrative"])), body_style))
            steps_desc = " -> ".join(
                f"{s.get('step', '')} ({', '.join(s.get('finding_ids') or s.get('rule_ids') or [])})"
                for s in (chain.get("steps") or [])
            )
            if steps_desc:
                story.append(Paragraph(f"Steps: {_safe_text(steps_desc)}", body_style))
        story.append(Spacer(1, 10))

    # Threat Intelligence Overlay (Advisory Intelligence)
    enrichment = _enrichment_payload(report)
    if enrichment:
        story.append(Paragraph("Threat Intelligence Overlay (Advisory Intelligence - Not Verified Findings)", h2_style))
        story.append(
            Paragraph(
                "<i>Advisory threat-intel overlay from CPE/CVE/KEV/EPSS lookup; items below are intelligence cues, not verified findings.</i>",
                body_style,
            )
        )
        kev_hits = enrichment.get("kev_hits") or []
        if kev_hits:
            story.append(Paragraph(f"<b>CISA KEV Hits:</b> {_safe_text(', '.join(kev_hits))}", body_style))
        for tex in enrichment.get("tech_exposures") or []:
            tech_title = f"{tex.get('tech_name', 'Technology')} {tex.get('version', '')}".strip()
            story.append(Paragraph(f"<b>{_safe_text(tech_title)}</b> ({_safe_text(str(tex.get('match_method', '')))}): <code>{_safe_text(str(tex.get('cpe', '-')))}</code>", body_style))
            for cve in tex.get("cves") or []:
                kev_flag = " [IN KEV]" if cve.get("in_kev") else ""
                story.append(
                    Paragraph(
                        f"- <code>{_safe_text(str(cve.get('cve_id', '')))}</code> CVSS {_safe_text(str(cve.get('cvss_score', '-')))} | EPSS {_safe_text(str(cve.get('epss_score', '-')))}{_safe_text(kev_flag)}",
                        body_style,
                    )
                )
        for fe in enrichment.get("finding_enrichments") or []:
            cves_str = ", ".join(fe.get("related_cves") or [])
            story.append(
                Paragraph(
                    f"- <code>{_safe_text(str(fe.get('rule_id', '-')))}</code>: Priority {_safe_text(str(fe.get('priority', '-')))} (SLA {_safe_text(str(fe.get('sla_hours', '-')))}h){' | ' + _safe_text(cves_str) if cves_str else ''}",
                    body_style,
                )
            )
        story.append(Spacer(1, 10))

    # Detailed Findings
    story.append(Paragraph("Detailed Findings", h2_style))

    order = ["confirmed", "candidate", "inconclusive", "error", "rejected"]
    findings_by_status: dict[str, list[Finding]] = {k: [] for k in order}
    for f in report.findings:
        s_val = f.status.value if hasattr(f.status, "value") else str(f.status)
        if s_val in findings_by_status:
            findings_by_status[s_val].append(f)
        else:
            findings_by_status.setdefault(s_val, []).append(f)

    obs_map = {o.id: o for o in report.observations}

    for st_name in order:
        group = findings_by_status.get(st_name, [])
        if not group:
            continue

        story.append(Paragraph(f"<b>Status: {st_name.upper()} ({len(group)})</b>", h2_style))

        for f in group:
            sev_val = f.severity.value if hasattr(f.severity, "value") else (str(f.severity) if f.severity else "none")
            conf_val = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence)

            finding_flowables: list[Any] = []
            phase_val = f.kill_chain_phase.value if hasattr(f.kill_chain_phase, "value") else (f.kill_chain_phase or "unassigned")
            finding_flowables.append(
                Paragraph(
                    f"<b>{_safe_text(f.check)}</b> - <code>{_safe_text(f.rule_id or f.check)}</code> "
                    f"| Phase: <b>{_safe_text(phase_val)}</b> | Severity: <b>{_safe_text(sev_val.upper())}</b> | Confidence: {_safe_text(conf_val)}"
                    + (f" | Auth Context: <code>{_safe_text(f.auth_context)}</code>" if f.auth_context else ""),
                    body_style,
                )
            )
            finding_flowables.append(
                Paragraph(f"<b>Rationale:</b> {_safe_text(f.rationale)}", body_style)
            )
            if f.reason_code:
                finding_flowables.append(
                    Paragraph(f"<b>Reason Code:</b> <code>{_safe_text(f.reason_code)}</code>", body_style)
                )
            if f.verification_predicate:
                finding_flowables.append(
                    Paragraph(f"<b>Predicate:</b> <code>{_safe_text(f.verification_predicate)}</code>", body_style)
                )
            if f.fingerprint:
                finding_flowables.append(
                    Paragraph(f"<b>Fingerprint:</b> <code>{_safe_text(f.fingerprint)}</code>", code_style)
                )
            if f.references:
                refs_str = ", ".join(_safe_text(r) for r in f.references)
                finding_flowables.append(Paragraph(f"<b>References:</b> {refs_str}", body_style))

            linked_obs = [obs_map[oid] for oid in f.observation_ids if oid in obs_map]
            if linked_obs:
                for o in linked_obs:
                    evidence_json = json.dumps(o.evidence, indent=2, sort_keys=True)
                    finding_flowables.append(
                        Paragraph(f"<b>Evidence ({_safe_text(o.kind)}):</b>", body_style)
                    )
                    finding_flowables.append(
                        Preformatted(_safe_text(evidence_json), code_style)
                    )

            finding_flowables.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0"), spaceBefore=4, spaceAfter=8))
            story.append(KeepTogether(finding_flowables))

    # Policy Blocks
    if report.policy_blocks:
        story.append(Paragraph("Policy Blocks", h2_style))
        for pb in report.policy_blocks:
            story.append(
                Paragraph(
                    f"<b>Target:</b> {_safe_text(pb.target)}<br/>"
                    f"<b>Reason:</b> {_safe_text(pb.reason)}<br/>"
                    f"<b>Message:</b> {_safe_text(pb.message)}",
                    callout_style,
                )
            )
            story.append(Spacer(1, 6))

    # Scan Warnings
    report_warnings = _report_warnings(report)
    if report_warnings:
        story.append(Paragraph(f"Scan Warnings ({len(report_warnings)})", h2_style))
        for w in report_warnings:
            story.append(
                Paragraph(
                    f"<b>{_safe_text(str(w.get('error_class', 'Warning')))}</b> "
                    f"(<code>{_safe_text(str(w.get('url', '-')))}</code>): "
                    f"{_safe_text(str(w.get('message', '')))}",
                    body_style,
                )
            )
        story.append(Spacer(1, 8))

    # Mandatory Limitations
    story.append(Paragraph("Mandatory Limitations", h2_style))
    limitations_items = "".join(f"&bull; {_safe_text(lim)}<br/>" for lim in report.limitations)
    story.append(Paragraph(limitations_items, body_style))

    doc.build(story)
    return resolved_path


render_pdf = write_pdf


def render_markdown(report: ScanReport, *, benchmark_label: str | None = None) -> str:
    """Render ScanReport as a clean GitHub-flavored Markdown document."""
    lines: list[str] = []
    lines.append("# Security Challenger Assessment Report")
    lines.append("")
    if benchmark_label:
        lines.append(f"> **Notice:** {benchmark_label}")
        lines.append("")

    kill_chain = _report_kill_chain(report)
    lines.append("## Assessment Metadata")
    lines.append(f"- **Run ID:** `{report.run_id}`")
    lines.append(f"- **Started At:** {report.started_at}")
    lines.append(f"- **Finished At:** {report.finished_at}")
    lines.append(f"- **Tool Version:** {report.tool_version}")
    lines.append(f"- **Trust Source:** {report.trust_source}")
    lines.append(f"- **Targets Scanned:** {', '.join(report.targets_scanned)}")
    if kill_chain:
        lines.append(f"- **Kill Chain Max Phase:** `{kill_chain.get('max_phase', 'not_recorded')}`")
        if kill_chain.get("out_of_scope_phases"):
            lines.append(f"- **Hard Stop Boundary:** {', '.join(kill_chain['out_of_scope_phases'])}")
    lines.append("")

    # Summary Metrics
    confirmed_count = sum(1 for f in report.findings if f.status == FindingStatus.confirmed)
    rejected_count = sum(1 for f in report.findings if f.status == FindingStatus.rejected)
    inconclusive_count = sum(1 for f in report.findings if f.status == FindingStatus.inconclusive)
    error_count = sum(1 for f in report.findings if f.status == FindingStatus.error)

    lines.append("## Summary of Findings")
    lines.append("| Status | Count |")
    lines.append("| :--- | :---: |")
    lines.append(f"| Confirmed Vulnerabilities | {confirmed_count} |")
    lines.append(f"| Rejected (Compliant / Clean) | {rejected_count} |")
    lines.append(f"| Inconclusive | {inconclusive_count} |")
    lines.append(f"| Execution Errors | {error_count} |")
    lines.append("")

    obs_map = {o.id: o for o in report.observations}
    exploitable_by_anyone = [f for f in report.findings if is_exploitable_by_anyone(f, obs_by_id=obs_map)]
    known_vuln_candidates = [f for f in report.findings if is_known_vulnerable_version_candidate(f)]

    lines.append(f"## Exploitable by Anyone ({len(exploitable_by_anyone)})")
    if not exploitable_by_anyone:
        lines.append("_None confirmed._")
    else:
        for f in exploitable_by_anyone:
            sev = (f.severity.value if hasattr(f.severity, "value") else str(f.severity or "")).upper()
            target = f.target_url or f.target_origin or "-"
            lines.append(f"- **[{sev}] `{f.rule_id or f.check}`** (`{target}`, auth: `{f.auth_context}`): {f.rationale}")
    lines.append("")

    lines.append(f"## Known-vulnerable components (unverified) ({len(known_vuln_candidates)})")
    if not known_vuln_candidates:
        lines.append("_None identified._")
    else:
        for f in known_vuln_candidates:
            target = f.target_url or f.target_origin or "-"
            lines.append(f"- **[CANDIDATE / UNVERIFIED] `{f.rule_id or f.check}`** (`{target}`): {f.rationale}")
    lines.append("")

    if kill_chain.get("phases"):
        lines.append("## Kill Chain Flow")
        lines.append("| Phase | Checks Run | Checks Skipped | Findings |")
        lines.append("| :--- | :--- | :--- | :---: |")
        for phase_name, phase_data in kill_chain["phases"].items():
            checks_run = ", ".join(phase_data.get("checks_run", [])) or "-"
            checks_skipped = ", ".join(phase_data.get("checks_skipped", [])) or "-"
            finding_counts = phase_data.get("findings", {})
            finding_total = sum(finding_counts.values()) if isinstance(finding_counts, dict) else 0
            lines.append(f"| {phase_name} | {checks_run} | {checks_skipped} | {finding_total} |")
        lines.append("")

    check_coverage = _report_check_coverage(report)
    lines.append("## Check Coverage")
    cov_summary = " · ".join(f"**{grp['label']}:** {grp['count']}" for grp in check_coverage.get("groups", []))
    lines.append(cov_summary)
    lines.append("")
    for grp in check_coverage.get("groups", []):
        items = grp.get("items") or []
        if not items:
            continue
        title = "Needs Setup" if grp["key"] == "needs_setup" else grp["label"]
        if grp["key"] == "needs_setup":
            lines.append(f"### {title} ({grp['count']})")
            for item in items:
                detail = f" — {item['detail']}" if item.get("detail") else ""
                hint = f" (Setup: {item['setup_hint']})" if item.get("setup_hint") else ""
                lines.append(f"- `{item['check']}`{detail}{hint}")
        else:
            names = ", ".join(f"`{item['check']}`" for item in items)
            lines.append(f"- **{title} ({grp['count']}):** {names}")
    lines.append("")

    attack_chains = kill_chain.get("attack_chains") or []
    if attack_chains:
        lines.append(f"## Demonstrated Attack Chains ({len(attack_chains)})")
        for chain in attack_chains:
            sev = str(chain.get("severity") or "medium").upper()
            cname = chain.get("name") or chain.get("chain_id") or "Attack Chain"
            cid = chain.get("chain_id") or ""
            lines.append(f"- **[{sev}] {cname}** (`{cid}`)")
            if chain.get("narrative"):
                lines.append(f"  - {chain['narrative']}")
            steps_desc = " -> ".join(
                f"`{s.get('step', '')}` ({', '.join(s.get('finding_ids') or s.get('rule_ids') or [])})"
                for s in (chain.get("steps") or [])
            )
            if steps_desc:
                lines.append(f"  - Steps: {steps_desc}")
        lines.append("")

    enrichment = _enrichment_payload(report)
    if enrichment:
        lines.append("## Threat Intelligence Overlay (Advisory Intelligence — Not Verified Findings)")
        lines.append("_Advisory threat-intel overlay from CPE/CVE/KEV/EPSS lookup; items below are intelligence cues, not verified findings._")
        kev_hits = enrichment.get("kev_hits") or []
        if kev_hits:
            lines.append(f"- **CISA KEV Hits:** {', '.join(kev_hits)}")
        for tex in enrichment.get("tech_exposures") or []:
            tech_title = f"{tex.get('tech_name', 'Technology')} {tex.get('version', '')}".strip()
            lines.append(f"- **{tech_title}** (`{tex.get('cpe', '-')}`, {tex.get('match_method', '-')})")
            for cve in tex.get("cves") or []:
                kev_flag = " **IN KEV**" if cve.get("in_kev") else ""
                lines.append(
                    f"  - `{cve.get('cve_id')}`: CVSS {cve.get('cvss_score', '-')} ({cve.get('cvss_severity', '-')}) | EPSS {cve.get('epss_score', '-')}{kev_flag}"
                )
        for fe in enrichment.get("finding_enrichments") or []:
            cves_str = ", ".join(fe.get("related_cves") or [])
            lines.append(
                f"- **Finding Overlay `{fe.get('rule_id', '-')}`:** priority {fe.get('priority', '-')} (SLA {fe.get('sla_hours', '-')}h)"
                + (f" — CVEs: {cves_str}" if cves_str else "")
            )
        lines.append("")

    # Detailed Findings Table
    lines.append("## Findings Detail")
    if not report.findings:
        lines.append("_No findings recorded._")
    else:
        lines.append("| Status | Severity | Phase | Auth Context | Check | Rule ID | Target | Rationale | References |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in report.findings:
            stat = f.status.value.upper()
            sev = (f.severity.upper() if f.severity else "-")
            phase = f.kill_chain_phase.value if hasattr(f.kill_chain_phase, "value") else (f.kill_chain_phase or "-")
            auth_ctx = f.auth_context or "-"
            rule = f.rule_id or "-"
            target = f.target_url or f.target_origin or "-"
            rat = f.rationale.replace("|", "\\|")
            refs = ", ".join(f.references) if f.references else "-"
            lines.append(f"| {stat} | {sev} | {phase} | {auth_ctx} | {f.check} | `{rule}` | {target} | {rat} | {refs} |")
    lines.append("")

    # Technology Fingerprinting / Informational Observations
    tech_obs = [obs for obs in report.observations if obs.kind == "technology_fingerprint"]
    if tech_obs:
        lines.append("## Discovered Technologies (Informational)")
        for obs in tech_obs:
            techs = obs.evidence.get("detected_technologies", [])
            if techs:
                lines.append(f"- **Detected:** {', '.join(techs)}")
            cats = obs.evidence.get("categories", {})
            for cat_name, cat_items in cats.items():
                lines.append(f"  - **{cat_name.replace('_', ' ').title()}:** {', '.join(cat_items)}")
        lines.append("")

    # Policy Blocks
    if report.policy_blocks:
        lines.append("## Policy Blocks")
        for pb in report.policy_blocks:
            lines.append(f"- **Target:** {pb.target} — **Reason:** `{pb.reason}`: {pb.message}")
        lines.append("")

    report_warnings = _report_warnings(report)
    if report_warnings:
        lines.append(f"## Scan Warnings ({len(report_warnings)})")
        for w in report_warnings:
            lines.append(f"- **`{w.get('error_class', 'Warning')}`** (`{w.get('url', '-')}`): {w.get('message', '')}")
        lines.append("")

    # Mandatory Limitations
    lines.append("## Mandatory Audit Limitations")
    for i, lim in enumerate(report.limitations, 1):
        lines.append(f"{i}. {lim}")
    lines.append("")

    return "\n".join(lines)


def write_markdown(
    report: ScanReport,
    path: Path,
    storage_directory: Path | None = None,
    *,
    benchmark_label: str | None = None,
) -> Path:
    """Serialize ScanReport to Markdown and write to disk, enforcing storage directory boundaries."""
    resolved_path = path.resolve()
    base_dir = (
        storage_directory
        or Path(report.config_summary.get("storage_directory", "./data"))
    ).resolve()

    if resolved_path == base_dir or base_dir not in resolved_path.parents:
        raise ValueError(
            f"Directory traversal rejected: target path '{resolved_path}' must be inside storage directory '{base_dir}'"
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    md_content = render_markdown(report, benchmark_label=benchmark_label)
    resolved_path.write_text(md_content, encoding="utf-8")
    return resolved_path


def render_txt(report: ScanReport, *, benchmark_label: str | None = None) -> str:
    """Render ScanReport as structured plain text."""
    lines: list[str] = []
    lines.append("=" * 80)
    lines.append(" SECURITY CHALLENGER ASSESSMENT REPORT")
    lines.append("=" * 80)
    if benchmark_label:
        lines.append(f"Notice: {benchmark_label}")
        lines.append("-" * 80)

    kill_chain = _report_kill_chain(report)
    lines.append(f"Run ID:          {report.run_id}")
    lines.append(f"Started At:      {report.started_at}")
    lines.append(f"Finished At:     {report.finished_at}")
    lines.append(f"Tool Version:    {report.tool_version}")
    lines.append(f"Trust Source:    {report.trust_source}")
    lines.append(f"Targets Scanned: {', '.join(report.targets_scanned)}")
    if kill_chain:
        lines.append(f"Kill Chain Max:  {kill_chain.get('max_phase', 'not_recorded')}")
        if kill_chain.get("out_of_scope_phases"):
            lines.append(f"Hard Stop After: {', '.join(kill_chain['out_of_scope_phases'])}")
    lines.append("-" * 80)

    confirmed_count = sum(1 for f in report.findings if f.status == FindingStatus.confirmed)
    rejected_count = sum(1 for f in report.findings if f.status == FindingStatus.rejected)
    inconclusive_count = sum(1 for f in report.findings if f.status == FindingStatus.inconclusive)
    error_count = sum(1 for f in report.findings if f.status == FindingStatus.error)

    lines.append("FINDINGS SUMMARY:")
    lines.append(f"  Confirmed:     {confirmed_count}")
    lines.append(f"  Rejected:      {rejected_count}")
    lines.append(f"  Inconclusive:  {inconclusive_count}")
    lines.append(f"  Errors:        {error_count}")
    lines.append("-" * 80)

    obs_map = {o.id: o for o in report.observations}
    exploitable_by_anyone = [f for f in report.findings if is_exploitable_by_anyone(f, obs_by_id=obs_map)]
    known_vuln_candidates = [f for f in report.findings if is_known_vulnerable_version_candidate(f)]

    lines.append(f"Exploitable by Anyone ({len(exploitable_by_anyone)}):")
    if not exploitable_by_anyone:
        lines.append("  (None confirmed)")
    else:
        for f in exploitable_by_anyone:
            sev = (f.severity.value if hasattr(f.severity, "value") else str(f.severity or "")).upper()
            target = f.target_url or f.target_origin or "-"
            lines.append(f"  [{sev}] {f.rule_id or f.check} ({target}, auth={f.auth_context}): {f.rationale}")
    lines.append("-" * 80)

    lines.append(f"Known-vulnerable components (unverified) ({len(known_vuln_candidates)}):")
    if not known_vuln_candidates:
        lines.append("  (None identified)")
    else:
        for f in known_vuln_candidates:
            target = f.target_url or f.target_origin or "-"
            lines.append(f"  [CANDIDATE] {f.rule_id or f.check} ({target}): {f.rationale}")
    lines.append("-" * 80)

    if kill_chain.get("phases"):
        lines.append("KILL CHAIN PHASES:")
        for phase_name, phase_data in kill_chain["phases"].items():
            run_list = ", ".join(phase_data.get("checks_run", [])) or "-"
            skipped_list = ", ".join(phase_data.get("checks_skipped", [])) or "-"
            finding_counts = phase_data.get("findings", {})
            finding_total = sum(finding_counts.values()) if isinstance(finding_counts, dict) else 0
            lines.append(f"  {phase_name}: run=[{run_list}] skipped=[{skipped_list}] findings={finding_total}")
        lines.append("-" * 80)

    check_coverage = _report_check_coverage(report)
    lines.append("CHECK COVERAGE:")
    cov_summary = " | ".join(f"{grp['label']}: {grp['count']}" for grp in check_coverage.get("groups", []))
    lines.append(f"  {cov_summary}")
    for grp in check_coverage.get("groups", []):
        items = grp.get("items") or []
        if not items:
            continue
        title = "Needs Setup" if grp["key"] == "needs_setup" else grp["label"]
        if grp["key"] == "needs_setup":
            lines.append(f"  {title} ({grp['count']}):")
            for item in items:
                detail = f" - {item['detail']}" if item.get("detail") else ""
                hint = f" (Setup: {item['setup_hint']})" if item.get("setup_hint") else ""
                lines.append(f"    * {item['check']}{detail}{hint}")
        else:
            names = ", ".join(item["check"] for item in items)
            lines.append(f"  {title} ({grp['count']}): {names}")
    lines.append("-" * 80)

    attack_chains = kill_chain.get("attack_chains") or []
    if attack_chains:
        lines.append(f"DEMONSTRATED ATTACK CHAINS ({len(attack_chains)}):")
        for chain in attack_chains:
            sev = str(chain.get("severity") or "medium").upper()
            cname = chain.get("name") or chain.get("chain_id") or "Attack Chain"
            lines.append(f"  [{sev}] {cname} ({chain.get('chain_id', '')})")
            if chain.get("narrative"):
                lines.append(f"    Narrative: {chain['narrative']}")
            steps_desc = " -> ".join(
                f"{s.get('step', '')} ({', '.join(s.get('finding_ids') or s.get('rule_ids') or [])})"
                for s in (chain.get("steps") or [])
            )
            if steps_desc:
                lines.append(f"    Steps:     {steps_desc}")
        lines.append("-" * 80)

    enrichment = _enrichment_payload(report)
    if enrichment:
        lines.append("THREAT INTELLIGENCE OVERLAY (ADVISORY INTELLIGENCE - NOT VERIFIED FINDINGS):")
        lines.append("  Note: Advisory CPE/CVE/KEV/EPSS cues only, not verified findings.")
        kev_hits = enrichment.get("kev_hits") or []
        if kev_hits:
            lines.append(f"  CISA KEV Hits: {', '.join(kev_hits)}")
        for tex in enrichment.get("tech_exposures") or []:
            tech_title = f"{tex.get('tech_name', 'Technology')} {tex.get('version', '')}".strip()
            lines.append(f"  Tech: {tech_title} ({tex.get('cpe', '-')}, {tex.get('match_method', '-')})")
            for cve in tex.get("cves") or []:
                kev_flag = " [IN KEV]" if cve.get("in_kev") else ""
                lines.append(
                    f"    - {cve.get('cve_id')}: CVSS {cve.get('cvss_score', '-')} ({cve.get('cvss_severity', '-')}) | EPSS {cve.get('epss_score', '-')}{kev_flag}"
                )
        for fe in enrichment.get("finding_enrichments") or []:
            lines.append(
                f"  Finding Overlay [{fe.get('rule_id', '-')}]: priority {fe.get('priority', '-')} (SLA {fe.get('sla_hours', '-')}h)"
            )
        lines.append("-" * 80)

    lines.append("DETAILED FINDINGS:")
    if not report.findings:
        lines.append("  (No findings recorded)")
    else:
        for f in report.findings:
            sev_str = f" [{f.severity.upper()}]" if f.severity else ""
            phase_str = f.kill_chain_phase.value if hasattr(f.kill_chain_phase, "value") else (f.kill_chain_phase or "unassigned")
            lines.append(f"  [{f.status.value.upper()}]{sev_str} {f.check} / {f.rule_id or 'unknown'} ({f.target_origin or 'target'})")
            lines.append(f"    Phase:       {phase_str}")
            if f.auth_context:
                lines.append(f"    AuthContext: {f.auth_context}")
            lines.append(f"    Rationale:   {f.rationale}")
            lines.append(f"    Predicate:   {f.verification_predicate}")
            if f.references:
                lines.append(f"    References:  {', '.join(f.references)}")
            lines.append("")

    tech_obs = [obs for obs in report.observations if obs.kind == "technology_fingerprint"]
    if tech_obs:
        lines.append("-" * 80)
        lines.append("DISCOVERED TECHNOLOGIES (INFORMATIONAL):")
        for obs in tech_obs:
            techs = obs.evidence.get("detected_technologies", [])
            lines.append(f"  Detected: {', '.join(techs) if techs else 'None identified'}")
        lines.append("")

    if report.policy_blocks:
        lines.append("-" * 80)
        lines.append("POLICY BLOCKS:")
        for pb in report.policy_blocks:
            lines.append(f"  [{pb.reason}] {pb.target}: {pb.message}")
        lines.append("")

    report_warnings = _report_warnings(report)
    if report_warnings:
        lines.append("-" * 80)
        lines.append(f"SCAN WARNINGS ({len(report_warnings)}):")
        for w in report_warnings:
            lines.append(f"  [{w.get('error_class', 'Warning')}] {w.get('url', '-')}: {w.get('message', '')}")
        lines.append("")

    lines.append("-" * 80)
    lines.append("MANDATORY LIMITATIONS:")
    for i, lim in enumerate(report.limitations, 1):
        lines.append(f"  {i}. {lim}")
    lines.append("=" * 80)

    return "\n".join(lines)


def write_txt(
    report: ScanReport,
    path: Path,
    storage_directory: Path | None = None,
    *,
    benchmark_label: str | None = None,
) -> Path:
    """Serialize ScanReport to plain text and write to disk, enforcing storage directory boundaries."""
    resolved_path = path.resolve()
    base_dir = (
        storage_directory
        or Path(report.config_summary.get("storage_directory", "./data"))
    ).resolve()

    if resolved_path == base_dir or base_dir not in resolved_path.parents:
        raise ValueError(
            f"Directory traversal rejected: target path '{resolved_path}' must be inside storage directory '{base_dir}'"
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    txt_content = render_txt(report, benchmark_label=benchmark_label)
    resolved_path.write_text(txt_content, encoding="utf-8")
    return resolved_path

