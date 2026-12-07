"""Native binary depth analysis: control-flow reachability evidence -> report.

Sixth weapon beside DAST, repo-scan, git-scan, apk-scan, and desktop-scan.
Where desktop-scan's import markers answer "does this binary reference a
dangerous API", deep-scan answers the stronger question: "is the dangerous
call actually REACHABLE from an entry point?" — it loads the binary with the
angr analysis library (a pip-installable Python library, fully offline;
nothing external is executed), recovers the control-flow graph, resolves
call sites of dangerous imported functions, and checks each for a call-graph
path from the binary's entry point.

Lenses:
  1. cfg    — function inventory + entry-point reachability
  2. sinks  — dangerous imports (exec, injection, weak crypto, buffer-unsafe
              memory calls) resolved to call sites, each labeled reachable /
              unreachable with the call-graph evidence

The binary is never executed — analysis is symbolic/static only. Reachability
is a strong candidate signal, still honestly labeled: confirmed exploitation
needs the dynamic layer.
"""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from pathlib import Path
from typing import Any

TOOL = "challenger-deep-scan"


class DeepScanError(Exception):
    """User-facing failure: bad input, unparseable/unsupported binary."""


def _require_angr():
    import logging
    try:
        # angr's own logger config can bypass per-logger levels set earlier;
        # mute globally just for the import (unicorn engine probe noise).
        logging.disable(logging.CRITICAL)
        try:
            import angr  # noqa: F401
        finally:
            logging.disable(logging.NOTSET)
    except ImportError as exc:
        raise DeepScanError(
            "Depth analysis requires the optional 'deep' extra: "
            "uv sync --extra deep  (or: pip install angr)"
        ) from exc


# ---------------------------------------------------------------- sink rules

# (id, severity, reachable-confidence, symbol regex, why, cwe)
DANGEROUS_SINK_RULES: list[tuple[str, str, str, str, str, str]] = [
    ("deep.sink.buffer-unsafe", "high", "high",
     r"^(strcpy|strcat|sprintf|vsprintf|gets|wcscpy|wcscat|swprintf|_mbscpy)$",
     "Buffer-unsafe memory call (no length bound) — classic stack/heap overflow "
     "primitive", "CWE-787"),
    ("deep.sink.shell-exec", "medium", "high",
     r"^(system|popen|_wsystem|WinExec|ShellExecute(A|W|ExA|ExW)?|"
     r"CreateProcess(A|W|AsUserA|AsUserW)?|execve|execlp|execvp)$",
     "Command/process execution call — attacker-influenced arguments mean "
     "command injection", "CWE-78"),
    ("deep.sink.process-injection", "medium", "high",
     r"^(CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|QueueUserAPC|"
     r"NtMapViewOfSection|SetWindowsHookEx(A|W)?|dlopen|dlsym)$",
     "Process-injection / foreign-memory primitive — code can be placed or run "
     "inside another process", "CWE-94"),
    ("deep.sink.weak-crypto", "medium", "medium",
     r"^(DES_set_key|DES_ecb_encrypt|DES_ecb3_encrypt|MD5_Init|MD5_Update|"
     r"MD5_Final|EVP_md5|EVP_des_ecb|CryptEncrypt)$",
     "Weak/legacy cryptographic primitive (DES/MD5-class)", "CWE-327"),
    ("deep.sink.format-scan", "medium", "medium",
     r"^(scanf|fscanf|sscanf|wscanf|fwscanf|swscanf)$",
     "Unbounded input scanner — %s without a width reads arbitrary memory "
     "amounts", "CWE-120"),
]

_COMPILED_SINKS = [(rid, sev, conf, re.compile(pat, re.IGNORECASE), why, cwe)
                   for rid, sev, conf, pat, why, cwe in DANGEROUS_SINK_RULES]

_MAX_CALLERS_PER_SINK = 10


# ---------------------------------------------------------------- pure core

def match_sink_rules(symbol_names: list[str]) -> dict[str, list[tuple[str, str, str, str]]]:
    """symbol name -> [(rule_id, severity, why, cwe)] for every rule it hits."""
    matched: dict[str, list[tuple[str, str, str, str]]] = {}
    for name in symbol_names:
        for rid, sev, _conf, pattern, why, cwe in _COMPILED_SINKS:
            if pattern.match(name):
                matched.setdefault(name, []).append((rid, sev, why, cwe))
    return matched


def build_sink_findings(
    *,
    matched: dict[str, list[tuple[str, str, str, str]]],
    callers: dict[str, list[int]],
    reachable: dict[str, bool],
    fmt_addr,
    artifact_label: str,
) -> list[dict]:
    """Turn sink matches + call-graph facts into findings.

    callers:  symbol -> function addresses that call it
    reachable: symbol -> True if ANY caller has a call-graph path from entry
    Pure: no angr objects involved — fully unit-testable.
    """
    findings: list[dict] = []
    for symbol, rules in sorted(matched.items()):
        fns = callers.get(symbol, [])[:_MAX_CALLERS_PER_SINK]
        is_reach = reachable.get(symbol, False)
        for rid, sev, why, cwe in rules:
            confidence = "high" if is_reach else "low"
            state = ("REACHABLE from an entry point" if is_reach
                     else "no call-graph path from an entry point found")
            excerpt = (f"{symbol} — {state}"
                       + (f"; called from {', '.join(fmt_addr(a) for a in fns)}"
                          if fns else "; no resolved call sites"))
            findings.append({
                "kind": "deep_sink", "rule": rid, "severity": sev,
                "confidence": confidence,
                "description": f"{why} ({cwe}) — {state}",
                "cwe": cwe,
                "file": artifact_label, "line": 0,
                "excerpt": excerpt[:240],
            })
    return findings


def cfg_stats(function_count: int, entry: int | None, unresolved: int) -> list[dict]:
    findings: list[dict] = []
    if function_count == 0:
        findings.append({
            "kind": "cfg", "rule": "deep.cfg.no-functions",
            "severity": "informational", "confidence": "high",
            "description": "No functions recovered — packed/obfuscated or "
                           "unrecognized code layout; static depth analysis is blind",
            "file": "", "line": 0, "excerpt": "",
        })
    if unresolved > 0:
        findings.append({
            "kind": "cfg", "rule": "deep.cfg.unresolved-indirect-calls",
            "severity": "informational", "confidence": "high",
            "description": f"{unresolved} indirect call/jump target(s) unresolved — "
                           "coverage is partial (typical for vtables/switch tables)",
            "file": "", "line": 0, "excerpt": f"{unresolved} indirect targets",
        })
    return findings


# ---------------------------------------------------------------- angr stage

def _symbol_names(proj: Any) -> dict[str, Any]:
    """Import/export symbol name -> cle Symbol, best effort across formats."""
    out: dict[str, Any] = {}
    main = proj.loader.main_object
    try:
        for name, sym in (getattr(main, "imports", None) or {}).items():
            if name and sym is not None:
                out[str(name)] = sym
    except Exception:
        pass
    try:
        for sym in proj.loader.symbols:
            name = getattr(sym, "name", None)
            if name:
                out.setdefault(str(name), sym)
    except Exception:
        pass
    return out


def build_angr_cfg(path: Path) -> tuple[Any, Any, float]:
    """Load *path* into an angr Project and compute CFGFast once."""
    _require_angr()
    import logging

    # silence known import-time noise (unicorn engine probe) and analysis chatter
    logging.getLogger("angr").setLevel(logging.ERROR)
    logging.getLogger("cle").setLevel(logging.ERROR)
    logging.getLogger("angr.state_plugins.unicorn_engine").setLevel(logging.CRITICAL)
    import angr

    try:
        proj = angr.Project(str(path), auto_load_libs=False)
    except Exception as exc:
        raise DeepScanError(f"failed to load binary: {exc}") from exc

    t_cfg = time.time()
    try:
        cfg = proj.analyses.CFGFast()
    except Exception as exc:
        raise DeepScanError(f"control-flow recovery failed: {exc}") from exc
    return proj, cfg, time.time() - t_cfg


def function_reachability_map(proj: Any, cfg: Any) -> dict[int, bool]:
    """Return ``{func_addr: reachable_from_entry}`` from a precomputed angr CFG."""
    import networkx as nx

    kb = cfg.kb
    functions = kb.functions
    callgraph = functions.callgraph
    entry = proj.entry
    out: dict[int, bool] = {}
    for addr in functions:
        try:
            out[int(addr)] = bool(
                addr == entry
                or (entry in callgraph and addr in callgraph and nx.has_path(callgraph, entry, addr))
            )
        except Exception:
            out[int(addr)] = False
    return out


def analyze_binary(
    path: Path,
    *,
    cfg_max_time_s: int = 180,
    proj: Any = None,
    cfg: Any = None,
    cfg_time: float | None = None,
) -> tuple[list[dict], dict]:
    """Run angr CFG recovery + sink reachability. Returns (findings, stats)."""
    _require_angr()
    raw = path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    if proj is None or cfg is None:
        proj, cfg, computed_time = build_angr_cfg(path)
        cfg_time = computed_time if cfg_time is None else cfg_time
    elif cfg_time is None:
        cfg_time = 0.0

    kb = cfg.kb
    functions = kb.functions
    callgraph = functions.callgraph  # networkx DiGraph: func_addr -> callee_addr
    entry = proj.entry

    # map: symbol name -> set of function addresses that call its stub/address
    symbols = _symbol_names(proj)
    matched = match_sink_rules(list(symbols))

    import networkx as nx

    callers: dict[str, list[int]] = {}
    reachable: dict[str, bool] = {}
    for name in matched:
        sym = symbols[name]
        addrs = set()
        for cand in {getattr(sym, "rebased_addr", None), getattr(sym, "linked_addr", None)}:
            if cand is None:
                continue
            # functions covering the stub address, plus direct callgraph edges
            try:
                fn = functions.floor_func(cand)
                if fn is not None:
                    addrs.add(fn.addr)
            except Exception:
                pass
            if cand in callgraph:
                addrs.update(callgraph.predecessors(cand))
        callers[name] = sorted(addrs)
        reachable[name] = False
        for a in addrs:
            try:
                if a == entry or (entry in callgraph and a in callgraph
                                  and nx.has_path(callgraph, entry, a)):
                    reachable[name] = True
                    break
            except Exception:
                continue

    fmt_addr = lambda a: f"0x{a:x}"  # noqa: E731
    findings = build_sink_findings(matched=matched, callers=callers,
                                   reachable=reachable, fmt_addr=fmt_addr,
                                   artifact_label=str(path))

    unresolved = 0
    try:
        unresolved = len(getattr(cfg, "indirect_jumps", {}) or {})
    except Exception:
        pass
    findings.extend(cfg_stats(len(functions), entry, unresolved))

    stats = {
        "binary_sha256": sha256,
        "binary_bytes": len(raw),
        "format": proj.loader.main_object.__class__.__name__,
        "arch": f"{proj.arch.name} ({proj.arch.bits}-bit)",
        "entry": hex(entry) if isinstance(entry, int) else str(entry),
        "functions": len(functions),
        "cfg_seconds": round(cfg_time, 2),
        "symbols_seen": len(symbols),
        "sink_symbols_matched": len(matched),
    }
    return findings, stats


# ---------------------------------------------------------------- report

from challenger.shared.reports import (
    SEV_ORDER as _SEV_ORDER,
    format_severity_counts as _format_sev_counts,
    render_findings_table as _render_findings_table,
    severity_summary_bullet as _sev_bullet,
    tally_findings as _tally_findings,
    write_weapon_reports as _write_weapon_reports,
)


def build_report(*, target: str, stats: dict, duration_s: float,
                 findings: list[dict]) -> dict:
    by_sev, by_kind = _tally_findings(
        findings,
        sort_key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f.get("rule", ""), f.get("excerpt", "")),
    )
    return {
        "tool": TOOL,
        "target": target,
        "binary": {
            "path": target,
            "sha256": stats["binary_sha256"],
            "size_bytes": stats["binary_bytes"],
            "format": stats["format"],
            "arch": stats["arch"],
            "entry": stats["entry"],
        },
        "stats": {**stats, "duration_seconds": round(duration_s, 2)},
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    b = report["binary"]
    lines = [
        f"# Deep Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
        f"- binary: {b['format']} · {b['arch']} · entry {b['entry']} · "
        f"{b['size_bytes']:,} bytes",
        f"- functions recovered: {report['stats']['functions']} · "
        f"cfg time: {report['stats']['cfg_seconds']}s · "
        f"duration: {report['stats']['duration_seconds']}s",
        _sev_bullet(report["counts_by_severity"]),
        "",
        "> Reachability is a strong candidate signal, not a confirmed exploit.",
        "",
    ]
    lines += _render_findings_table(report["findings"], include_kind=False, include_location=False)
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: Path) -> dict[str, str]:
    sev_txt = _format_sev_counts(report["counts_by_severity"], sep=":", sort=False) or "clean"
    return _write_weapon_reports(
        report,
        out_dir,
        render_markdown=render_markdown,
        txt_summary=(
            f"deep scan {report['report_id']} — {report['target']}\n"
            f"functions {report['stats']['functions']} · "
            f"findings {len(report['findings'])} ({sev_txt})\n"
        ),
    )


# ---------------------------------------------------------------- orchestrate

def run_deep_scan(target: str) -> dict:
    """Depth-scan a local PE/ELF/Mach-O binary. Returns the report dict."""
    t0 = time.time()
    p = Path(target)
    if not p.is_file():
        raise DeepScanError(f"not a file: {target!r}")
    findings, stats = analyze_binary(p)
    report = build_report(target=str(p), stats=stats,
                          duration_s=time.time() - t0, findings=findings)
    report["report_id"] = f"deep-scan-{uuid.uuid4().hex[:12]}"
    return report
