"""Mission orchestration: one target, every relevant blade, one fused report.

The correlation layer above the ten weapons. A single blade answers one
question about one artifact; a mission takes ONE target, auto-detects what it
is (web URL, GitHub repo, source directory, .apk, .ipa, or binary), runs
every blade relevant to that class, and then FUSES the results:

  1. dedupe      — the same finding surfaced by two blades is merged, keeping
                   every contributing blade on the record (corroborated_by).
  2. corroborate — secrets are matched cross-blade by (rule, sha256): a key
                   found in the working tree AND in git history is a strictly
                   worse exposure than either alone; a key found ONLY in
                   history is a rotated-out but still-recoverable credential.
  3. cross-check — http(s) endpoints recovered by static blades (apk / ipa /
                   desktop / deep / rev / emu) are merged into one inventory;
                   with --probe each unique endpoint is fetched once (bounded,
                   opt-in) and labeled reachable/unreachable AT MISSION TIME.
                   Reachability is corroboration of attack surface, never a
                   claim of exploitability.

Blade failures are contained: one blade raising does not kill the mission —
the report records the blade's status and error and the remaining blades
still fuse. Findings keep their per-blade honest labels (candidates stay
candidates); fusion ADDS corroboration evidence, it never upgrades a static
candidate into a confirmed exploit.

Blade selection:
  URL        -> web-scan   (opt-in via --web; builds an in-code quick-profile
                            config, authorization acknowledged by the flag)
  GitHub URL -> repo-scan  (history needs a LOCAL clone — noted in report)
  directory  -> repo-scan  (+ git-scan when a .git directory is present)
  .apk       -> apk-scan
  .ipa       -> ipa-scan
  binary     -> desktop-scan, deep-scan, rev-scan (+ emu-scan via --emu)
"""

from __future__ import annotations

import json
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable

TOOL = "itadori-mission"

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}

_BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".o", ".a"}
_BINARY_MAGICS = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                  b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


class MissionError(Exception):
    """Raised for unusable mission targets or options."""


# ---------------------------------------------------------------- target routing

def detect_target_class(target: str) -> str:
    """Classify a mission target. Returns one of:
    'url', 'github', 'directory', 'apk', 'ipa', 'binary'."""
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        if parsed.hostname and parsed.hostname.lower() in ("github.com", "www.github.com"):
            return "github"
        return "url"
    p = Path(target)
    if p.is_dir():
        return "directory"
    if p.is_file():
        suffix = p.suffix.lower()
        if suffix == ".apk":
            return "apk"
        if suffix == ".ipa":
            return "ipa"
        if suffix in _BINARY_EXTS:
            return "binary"
        try:
            with p.open("rb") as fh:
                head = fh.read(4)
            if any(head.startswith(m) for m in _BINARY_MAGICS):
                return "binary"
        except OSError:
            pass
    raise MissionError(
        f"Cannot classify target: {target!r}. Expected an http(s) URL, a "
        "GitHub URL, a local directory, an .apk/.ipa, or a binary file."
    )


def plan_blades(target_class: str, target: str, *,
                web: bool = False, emu: bool = False) -> list[str]:
    """Ordered blade plan for a target class."""
    if target_class == "url":
        if not web:
            raise MissionError(
                "Web targets need the web blade, which performs active testing. "
                "Re-run with --web to confirm you are authorized to test this host."
            )
        return ["web-scan"]
    if target_class == "github":
        return ["repo-scan"]
    if target_class == "directory":
        blades = ["repo-scan"]
        if (Path(target) / ".git").is_dir():
            blades.append("git-scan")
        return blades
    if target_class == "apk":
        return ["apk-scan"]
    if target_class == "ipa":
        return ["ipa-scan"]
    if target_class == "binary":
        blades = ["desktop-scan", "deep-scan", "rev-scan"]
        if emu:
            blades.append("emu-scan")
        return blades
    raise MissionError(f"Unknown target class: {target_class}")


# ---------------------------------------------------------------- blade runners

def _run_web(target: str, **_: Any) -> dict:
    """Run the web DAST blade against a URL with an in-code quick-profile config.

    --web on the CLI is the operator's authorization acknowledgment; the
    generated config records that in authorization.acknowledged.
    """
    from challenger.config import AppConfig, ScopeConfig
    from challenger.net.transport import PinnedTransport
    from challenger.net.resolver import SystemResolver
    from challenger.runner import run_scan

    parsed = urllib.parse.urlsplit(target)
    host = parsed.hostname
    if not host:
        raise MissionError(f"URL has no host: {target!r}")
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=[host]),
        targets=[target],
        profile="quick",
    )
    config = config.model_copy(update={"authorization": config.authorization.model_copy(
        update={"acknowledged": True})})
    transport = PinnedTransport(config, resolver=SystemResolver())
    report = run_scan(config, transport=transport)
    findings = []
    for f in report.findings:
        if f.status.value != "confirmed":
            continue
        findings.append({
            "kind": "web",
            "rule": f.rule_id or f.check,
            "severity": f.severity.value if f.severity else "informational",
            "confidence": f.confidence.value,
            "description": f.rationale,
            "file": f.target_url or f.target_origin or "",
            "line": 0,
            "excerpt": "",
            "status": "confirmed",
        })
    return {
        "tool": "itadori-web",
        "target": target,
        "report_id": report.run_id,
        "stats": {
            "targets_scanned": len(report.targets_scanned),
            "observations": len(report.observations),
            "duration_seconds": 0.0,
        },
        "findings": findings,
        "endpoints": [],
    }


def _run_git(target: str, *, max_commits: int = 200, **_: Any) -> dict:
    from challenger.secrets.githistory import scan_git_history
    from challenger.secrets.model import (
        builtin_secret_rules_directory,
        load_secret_rules,
    )

    rules, load_errors = load_secret_rules([builtin_secret_rules_directory()])
    if load_errors:
        raise MissionError(
            f"git-scan: {len(load_errors)} secret rule file(s) failed to load: "
            + "; ".join(f"{e.path}: {e.error}" for e in load_errors[:3])
        )
    report = scan_git_history(Path(target), rules, max_commits=max_commits)
    report["report_id"] = f"git-scan-{uuid.uuid4().hex[:12]}"
    # Normalize finding shape to the common artifact-blade shape.
    for f in report["findings"]:
        f["kind"] = "secret"
        f["rule"] = f.pop("rule_id")
        f["file"] = f.pop("path")
        f["line"] = 0
        f["excerpt"] = f.pop("line_redacted", "")
    return report


def _run_repo(target: str, *, intel: bool = True, **_: Any) -> dict:
    from challenger.reposcan import run_repo_scan
    return run_repo_scan(target, intel=intel)


def _run_apk(target: str, **_: Any) -> dict:
    from challenger.apkscan import run_apk_scan
    return run_apk_scan(target)


def _run_ipa(target: str, **_: Any) -> dict:
    from challenger.ipascan import run_ipa_scan
    return run_ipa_scan(target)


def _run_desktop(target: str, **_: Any) -> dict:
    from challenger.desktopscan import run_desktop_scan
    return run_desktop_scan(target)


def _run_deep(target: str, **_: Any) -> dict:
    from challenger.deepscan import run_deep_scan
    return run_deep_scan(target)


def _run_rev(target: str, **_: Any) -> dict:
    from challenger.revscan import run_rev_scan
    return run_rev_scan(target)


def _run_emu(target: str, **_: Any) -> dict:
    from challenger.emuscan import run_emu_scan
    return run_emu_scan(target)


_BLADE_RUNNERS: dict[str, Callable[..., dict]] = {
    "web-scan": _run_web,
    "repo-scan": _run_repo,
    "git-scan": _run_git,
    "apk-scan": _run_apk,
    "ipa-scan": _run_ipa,
    "desktop-scan": _run_desktop,
    "deep-scan": _run_deep,
    "rev-scan": _run_rev,
    "emu-scan": _run_emu,
}


# ---------------------------------------------------------------- fusion

def _norm_finding(blade: str, f: dict) -> dict:
    return {
        "blade": blade,
        "kind": f.get("kind", "unknown"),
        "rule": f.get("rule", ""),
        "severity": f.get("severity", "informational"),
        "confidence": f.get("confidence", "medium"),
        "description": f.get("description", ""),
        "location": (f"{f['file']}:{f['line']}" if f.get("line")
                     else f.get("file", "")),
        "excerpt": f.get("excerpt", ""),
        "sha256": f.get("sha256"),
        "status": f.get("status", "candidate"),
    }


def _dedupe_key(f: dict) -> tuple:
    if f["kind"] == "secret" and f.get("sha256"):
        return ("secret", f["rule"], f["sha256"])
    return (f["kind"], f["rule"], f["location"], f.get("excerpt", "")[:80])


def fuse(blade_reports: dict[str, dict]) -> dict:
    """Merge per-blade reports into fused findings + corroboration views."""
    fused: dict[tuple, dict] = {}
    for blade, report in blade_reports.items():
        for raw in report.get("findings", []):
            f = _norm_finding(blade, raw)
            key = _dedupe_key(f)
            if key in fused:
                existing = fused[key]
                if blade not in existing["corroborated_by"]:
                    existing["corroborated_by"].append(blade)
                # Keep the worst severity seen across blades.
                if _SEV_ORDER.get(f["severity"], 9) < _SEV_ORDER.get(existing["severity"], 9):
                    existing["severity"] = f["severity"]
                if f["location"] and f["location"] not in existing["locations"]:
                    existing["locations"].append(f["location"])
            else:
                f["corroborated_by"] = [blade]
                f["locations"] = [f["location"]] if f["location"] else []
                fused[key] = f
    findings = sorted(
        fused.values(),
        key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f["kind"], f["rule"]),
    )

    # Secret corroboration view: working-tree vs history-only.
    secrets = [f for f in findings if f["kind"] == "secret" and f.get("sha256")]
    corroborated_secrets = []
    for s in secrets:
        blades = set(s["corroborated_by"])
        if "git-scan" in blades and blades - {"git-scan"}:
            exposure = "live_and_historical"
            note = ("Present in the working tree AND recoverable from git "
                    "history — rotate immediately and purge history.")
        elif "git-scan" in blades:
            exposure = "history_only"
            note = ("Removed from the working tree but still recoverable "
                    "from git history — the credential must be rotated.")
        else:
            exposure = "live"
            note = "Present in the scanned artifact(s)."
        corroborated_secrets.append({
            "rule": s["rule"],
            "sha256": s["sha256"],
            "severity": s["severity"],
            "exposure": exposure,
            "note": note,
            "blades": sorted(blades),
            "locations": s["locations"],
        })
    corroborated_secrets.sort(key=lambda s: (_SEV_ORDER.get(s["severity"], 9), s["rule"]))

    # Endpoint inventory across static blades.
    inventory: dict[str, dict] = {}
    for blade, report in blade_reports.items():
        for url in report.get("endpoints", []) or []:
            if not isinstance(url, str):
                continue
            norm = url.strip().rstrip("/")
            if not norm:
                continue
            entry = inventory.setdefault(norm, {"url": norm, "blades": []})
            if blade not in entry["blades"]:
                entry["blades"].append(blade)
    endpoint_inventory = sorted(
        inventory.values(),
        key=lambda e: (-len(e["blades"]), e["url"]),
    )
    return {
        "findings": findings,
        "corroborated_secrets": corroborated_secrets,
        "endpoint_inventory": endpoint_inventory,
    }


# ---------------------------------------------------------------- endpoint probe

def probe_endpoints(inventory: list[dict], *, max_endpoints: int = 25,
                    timeout_s: float = 5.0,
                    http_get: Callable[..., Any] | None = None) -> list[dict]:
    """Fetch each unique http(s) endpoint once and record reachability.

    Opt-in (--probe). Reachability corroborates attack surface at mission
    time; it is NOT a vulnerability verdict.
    """
    import httpx

    get = http_get
    client = None
    if get is None:
        client = httpx.Client(follow_redirects=False, timeout=timeout_s,
                              headers={"User-Agent": "itadori-mission/1.0"})
        get = client.get
    probed = 0
    try:
        for entry in inventory:
            if probed >= max_endpoints:
                break
            url = entry["url"]
            if not url.lower().startswith(("http://", "https://")):
                entry["probe"] = {"attempted": False, "reason": "non-http scheme"}
                continue
            probed += 1
            try:
                resp = get(url)
                entry["probe"] = {
                    "attempted": True,
                    "reachable": True,
                    "status_code": resp.status_code,
                    "note": "responded at mission time",
                }
            except Exception as exc:  # httpx.TransportError and friends
                entry["probe"] = {
                    "attempted": True,
                    "reachable": False,
                    "error": type(exc).__name__,
                    "note": "did not respond at mission time",
                }
    finally:
        if client is not None:
            client.close()
    return inventory


# ---------------------------------------------------------------- report

def build_report(*, target: str, target_class: str, blade_results: list[dict],
                 fused: dict, duration_s: float, notes: list[str]) -> dict:
    findings = fused["findings"]
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    return {
        "tool": TOOL,
        "target": target,
        "target_class": target_class,
        "report_id": f"mission-{uuid.uuid4().hex[:12]}",
        "stats": {
            "blades_planned": len(blade_results),
            "blades_ok": sum(1 for b in blade_results if b["status"] == "ok"),
            "blades_failed": sum(1 for b in blade_results if b["status"] == "error"),
            "duration_seconds": round(duration_s, 2),
        },
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "notes": notes,
        "blades": [
            {k: v for k, v in b.items() if k != "report"} for b in blade_results
        ],
        "corroborated_secrets": fused["corroborated_secrets"],
        "endpoint_inventory": fused["endpoint_inventory"],
        "findings": findings,
        "blade_reports": {b["name"]: b["report"] for b in blade_results
                          if b["status"] == "ok" and b.get("report") is not None},
    }


def _blade_cell(b: dict) -> str:
    if b["status"] != "ok":
        return f"{b['name']} ({b['status']})"
    return f"{b['name']} (ok, {b['duration_seconds']}s)"


def render_markdown(report: dict) -> str:
    lines = [
        f"# Mission — {report['target']}",
        "",
        f"- tool: `{report['tool']}` · class: `{report['target_class']}`",
        "- blades: " + " · ".join(_blade_cell(b) for b in report["blades"]),
        f"- duration: {report['stats']['duration_seconds']}s",
        "- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                  key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none",
    ]
    for note in report.get("notes", []):
        lines.append(f"- note: {note}")
    lines += [
        "",
        "> Fused from multiple blades. Static findings remain candidates;",
        "> corroboration records agreement between blades, not exploit proof.",
        "",
    ]

    corroborated = report.get("corroborated_secrets", [])
    if corroborated:
        lines += [f"## Corroborated secrets ({len(corroborated)})", "",
                  "| severity | rule | exposure | blades | locations |",
                  "|---|---|---|---|---|"]
        for s in corroborated:
            locs = "; ".join(s["locations"][:3]) or "—"
            lines.append(f"| {s['severity']} | {s['rule']} | {s['exposure']} "
                         f"| {', '.join(s['blades'])} | {locs} |")
        lines.append("")

    inventory = report.get("endpoint_inventory", [])
    if inventory:
        lines += [f"## Endpoint inventory ({len(inventory)})", "",
                  "| endpoint | blades | probe |", "|---|---|---|"]
        for e in inventory[:100]:
            probe = e.get("probe")
            if probe and probe.get("attempted"):
                cell = (f"reachable ({probe['status_code']})" if probe.get("reachable")
                        else f"unreachable ({probe.get('error', '?')})")
            elif probe:
                cell = probe.get("reason", "not probed")
            else:
                cell = "not probed"
            lines.append(f"| {e['url']} | {', '.join(e['blades'])} | {cell} |")
        if len(inventory) > 100:
            lines.append(f"| … and {len(inventory) - 100} more (see JSON) | | |")
        lines.append("")

    if report["findings"]:
        lines += ["## Fused findings", "",
                  "| severity | kind | rule | blades | location | detail |",
                  "|---|---|---|---|---|---|"]
        for f in report["findings"]:
            loc = "; ".join(f["locations"][:2]) or "—"
            detail = f["description"]
            if f.get("excerpt"):
                detail += f" — `{f['excerpt'][:80]}`"
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} "
                         f"| {', '.join(f['corroborated_by'])} | {loc} | {detail} |")
    else:
        lines.append("No findings.")
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report["report_id"]
    paths = {}
    (p := base.with_suffix(".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
    paths["json"] = str(p)
    (p := base.with_suffix(".md")).write_text(render_markdown(report), encoding="utf-8")
    paths["markdown"] = str(p)
    (p := base.with_suffix(".txt")).write_text(
        f"mission {report['report_id']} — {report['target']} ({report['target_class']})\n"
        f"blades {report['stats']['blades_ok']}/{report['stats']['blades_planned']} ok · "
        f"findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths


# ---------------------------------------------------------------- orchestrate

def run_mission(
    target: str,
    *,
    web: bool = False,
    emu: bool = False,
    probe: bool = False,
    probe_max: int = 25,
    max_commits: int = 200,
    intel: bool = True,
    http_get: Callable[..., Any] | None = None,
) -> dict:
    """Run every relevant blade against one target and fuse the results."""
    t0 = time.time()
    target_class = detect_target_class(target)
    blades = plan_blades(target_class, target, web=web, emu=emu)

    notes: list[str] = []
    if target_class == "github":
        notes.append("GitHub URL: scanned the current tree (zipball). History "
                     "secrets need a local clone — run mission on the cloned "
                     "directory to add git-scan.")

    blade_results: list[dict] = []
    blade_reports: dict[str, dict] = {}
    for name in blades:
        runner = _BLADE_RUNNERS[name]
        bt0 = time.time()
        try:
            report = runner(target, max_commits=max_commits, intel=intel)
        except MissionError:
            raise
        except Exception as exc:
            blade_results.append({
                "name": name, "status": "error",
                "duration_seconds": round(time.time() - bt0, 2),
                "findings": 0, "error": f"{type(exc).__name__}: {exc}",
            })
            notes.append(f"{name} failed and was excluded from fusion: "
                         f"{type(exc).__name__}: {exc}")
            continue
        blade_reports[name] = report
        blade_results.append({
            "name": name, "status": "ok",
            "duration_seconds": round(time.time() - bt0, 2),
            "findings": len(report.get("findings", [])),
            "report": report,
        })

    fused = fuse(blade_reports)
    if probe and fused["endpoint_inventory"]:
        probe_endpoints(fused["endpoint_inventory"], max_endpoints=probe_max,
                        http_get=http_get)
    elif probe:
        notes.append("--probe requested but no http(s) endpoints were recovered.")

    return build_report(
        target=target, target_class=target_class,
        blade_results=blade_results, fused=fused,
        duration_s=time.time() - t0, notes=notes,
    )


def worst_severity_rank(report: dict) -> int:
    """0 when clean; higher = worse. Exit-code helper for the CLI."""
    return max((_SEV_RANK.get(f["severity"], 0) for f in report["findings"]),
               default=0)
