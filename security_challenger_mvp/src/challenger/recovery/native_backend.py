"""Native PE/ELF/Mach-O C-like pseudocode recovery backend (Ghidra headless + angr fallback)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from challenger.recovery.base import (
    BackendStatus,
    RecoveryLimits,
    RecoveryManifest,
    RecoverySandboxError,
    RecoveredUnit,
    probe_tool,
    run_sandboxed_subprocess,
    sha256_file,
    validate_relpath,
)

_UNSET: Any = object()

# Compact Ghidra FlatProgramAPI post-script writing C-like pseudocode + JSON manifest.
_GHIDRA_POSTSCRIPT_JAVA = """
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import java.io.File;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;

public class ExportPseudo extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outRootPath = System.getenv("CHALLENGER_PSEUDO_OUT");
        if (outRootPath == null || outRootPath.isEmpty()) return;
        File outRoot = new File(outRootPath);
        File decompDir = new File(outRoot, "decompiled");
        decompDir.mkdirs();

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        List<String> manifest = new ArrayList<>();
        int count = 0;
        for (Function fn : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled() || count >= 500) break;
            if (fn.isThunk()) continue;
            count++;
            String safeName = fn.getName().replaceAll("[^A-Za-z0-9_]", "_");
            String addr = "0x" + fn.getEntryPoint().toString();
            String rel = "decompiled/" + safeName + "_" + addr + ".pseudo.c";
            File dst = new File(outRoot, rel);
            DecompileResults res = ifc.decompileFunction(fn, 15, monitor);
            String status = "failed";
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                try (FileWriter fw = new FileWriter(dst)) {
                    fw.write("/* C-LIKE PSEUDOCODE ONLY — NOT ORIGINAL SOURCE (Ghidra) */\\n");
                    fw.write(res.getDecompiledFunction().getC());
                }
                status = "recovered";
            }
            manifest.add(String.format(
                "{\\"function\\":\\"%s\\",\\"address\\":\\"%s\\",\\"relpath\\":\\"%s\\",\\"status\\":\\"%s\\"}",
                safeName, addr, rel, status
            ));
        }
        ifc.dispose();
        try (FileWriter mf = new FileWriter(new File(outRoot, "ghidra_manifest.json"))) {
            mf.write("[" + String.join(",", manifest) + "]");
        }
    }
}
"""


def probe_ghidra(explicit_tool: Path | None = None) -> BackendStatus:
    """Discover Ghidra `analyzeHeadless` cleanly without crashing if absent."""
    cand = explicit_tool
    if cand is None:
        gh_home = os.environ.get("GHIDRA_HOME") or os.environ.get("GHIDRA_INSTALL_DIR")
        if gh_home:
            ext = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
            p = Path(gh_home) / "support" / ext
            if p.is_file():
                cand = p
    return probe_tool(
        "analyzeHeadless",
        install_hint="ghidra",
        explicit_path=cand,
        version_args=("-help",),
    )


def _safe_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:64] or "sub"


def apply_reachability(
    findings: list[dict[str, Any]],
    reach_by_addr: dict[int, bool] | None,
) -> list[dict[str, Any]]:
    """Annotate native pseudocode findings with `deep-scan` call-graph reachability."""
    reach_map = reach_by_addr or {}
    for f in findings:
        rule = str(f.get("rule") or "")
        origin = f.get("origin") or {}
        if not (rule.startswith("sink.c.") or origin.get("source_fidelity") == "pseudocode"):
            continue
        addr_raw = origin.get("address")
        parsed_addr: int | None = None
        if isinstance(addr_raw, str) and addr_raw:
            try:
                parsed_addr = int(addr_raw, 16)
            except ValueError:
                parsed_addr = None
        elif isinstance(addr_raw, int):
            parsed_addr = addr_raw

        if parsed_addr is None or parsed_addr not in reach_map:
            f["reachability"] = "unknown"
            origin["reachable"] = None
            f["confidence"] = "low"
            f["origin"] = origin
            continue

        is_reach = bool(reach_map[parsed_addr])
        origin["reachable"] = is_reach
        f["origin"] = origin
        if is_reach:
            f["reachability"] = "reachable"
            f["confidence"] = "high"
            if "[REACHABLE" not in f["description"]:
                f["description"] += " [REACHABLE from binary entry]"
        else:
            f["reachability"] = "unreachable"
            f["confidence"] = "low"
            if f.get("severity") == "high":
                f["severity"] = "medium"
            if "[UNREACHABLE" not in f["description"]:
                f["description"] += " [UNREACHABLE — no call-graph path from entry]"
    return findings


def recover_native(
    input_path: Path,
    out_dir: Path,
    limits: RecoveryLimits | None = None,
    *,
    explicit_tool: Path | None = _UNSET,
    proj: Any = None,
    cfg: Any = None,
    max_functions: int = 24,
) -> RecoveryManifest:
    """Recover C-like pseudocode via Ghidra headless, or `angr` decompiler fallback."""
    t0 = time.time()
    lim = limits or RecoveryLimits()
    out_dir.mkdir(parents=True, exist_ok=True)
    in_hash = sha256_file(input_path) if input_path.is_file() else ""

    if explicit_tool is None:
        status = BackendStatus(
            backend="ghidra",
            available=False,
            status="needs_setup",
            tool_name="analyzeHeadless",
            install_hint="needs setup: install ghidra",
        )
    elif explicit_tool is _UNSET:
        status = probe_ghidra()
    else:
        status = probe_ghidra(explicit_tool)

    # ------------------------------------------------- Primary: Ghidra Headless
    if status.available and status.executable:
        tmp_proj = Path(tempfile.mkdtemp(prefix="challenger-ghidra-"))
        script_dir = tmp_proj / "scripts"
        script_dir.mkdir(parents=True, exist_ok=True)
        (script_dir / "ExportPseudo.java").write_text(_GHIDRA_POSTSCRIPT_JAVA, encoding="utf-8")
        timed_out = False
        try:
            try:
                run_sandboxed_subprocess(
                    [
                        status.executable,
                        str(tmp_proj),
                        "challenger_tmp",
                        "-import",
                        str(input_path),
                        "-scriptPath",
                        str(script_dir),
                        "-postScript",
                        "ExportPseudo.java",
                        "-deleteProject",
                    ],
                    cwd=out_dir,
                    timeout_s=lim.timeout_s,
                    max_output_bytes=lim.max_stdout_bytes,
                    env_extra={"CHALLENGER_PSEUDO_OUT": str(out_dir.resolve())},
                )
            except RecoverySandboxError as exc:
                if "timed out" in str(exc).lower():
                    timed_out = True
                else:
                    return RecoveryManifest(
                        input_format="native",
                        input_sha256=in_hash,
                        backend_name="ghidra-headless",
                        backend_version=status.tool_version or "unknown",
                        backend_status="error",
                        install_hint=str(exc),
                        output_dir=str(out_dir),
                        duration_seconds=time.time() - t0,
                        units=[],
                    )

            units: list[RecoveredUnit] = []
            total_written = 0
            manifest_file = out_dir / "ghidra_manifest.json"
            if manifest_file.is_file():
                try:
                    entries = json.loads(manifest_file.read_text(encoding="utf-8"))
                except ValueError:
                    entries = []
                for ent in entries[:lim.max_units]:
                    rel = ent.get("relpath")
                    st = ent.get("status", "failed")
                    file_sha = None
                    if rel and st in ("recovered", "partial"):
                        try:
                            dest = validate_relpath(str(rel), out_dir)
                            if dest.is_file():
                                blob = dest.read_bytes()
                                total_written += len(blob)
                                file_sha = hashlib.sha256(blob).hexdigest()
                        except RecoverySandboxError:
                            st = "failed"
                            rel = None
                    units.append(
                        RecoveredUnit(
                            unit_id=str(ent.get("function") or ent.get("address") or "sub"),
                            kind="function",
                            address=ent.get("address"),
                            status=st if st in ("recovered", "partial", "failed") else "failed",
                            reason=ent.get("reason"),
                            relpath=rel,
                            sha256=file_sha,
                        )
                    )
            return RecoveryManifest(
                input_format="native",
                input_sha256=in_hash,
                backend_name="ghidra-headless",
                backend_version=status.tool_version or "unknown",
                backend_status="ready",
                output_dir=str(out_dir),
                duration_seconds=time.time() - t0,
                timed_out=timed_out,
                total_bytes_written=total_written,
                units=units,
            )
        finally:
            shutil.rmtree(tmp_proj, ignore_errors=True)

    # ----------------------------------------------- Fallback: existing angr
    from challenger.revscan import decompile_interesting

    blocks, dec_stats = decompile_interesting(
        input_path,
        max_functions=min(max_functions, lim.max_units),
        proj=proj,
        cfg=cfg,
    )
    decomp_dir = out_dir / "decompiled"
    decomp_dir.mkdir(parents=True, exist_ok=True)
    units = []
    total_written = 0
    root_res = out_dir.resolve()

    for b in blocks:
        fn_name = _safe_filename(str(b.get("function") or "sub"))
        addr = str(b.get("address") or "0x0")
        rel_str = f"decompiled/{fn_name}_{addr}.pseudo.c"
        dest = validate_relpath(rel_str, out_dir)
        text = (
            "/* C-LIKE PSEUDOCODE ONLY — NOT ORIGINAL SOURCE (angr fallback) */\n"
            + str(b.get("pseudocode") or "")
        )
        blob = text.encode("utf-8", errors="replace")
        if total_written + len(blob) > lim.max_output_bytes:
            break
        dest.write_bytes(blob)
        total_written += len(blob)
        units.append(
            RecoveredUnit(
                unit_id=str(b.get("function") or addr),
                kind="function",
                address=addr,
                status="recovered",
                relpath=dest.resolve().relative_to(root_res).as_posix(),
                sha256=hashlib.sha256(blob).hexdigest(),
            )
        )

    failed_cnt = int(dec_stats.get("functions_failed", 0) or 0)
    for idx in range(failed_cnt):
        units.append(
            RecoveredUnit(
                unit_id=f"angr_failed_{idx + 1}",
                kind="function",
                status="failed",
                reason="angr decompiler did not emit pseudocode for sink-adjacent function",
            )
        )

    return RecoveryManifest(
        input_format="native",
        input_sha256=in_hash,
        backend_name="angr-fallback",
        backend_version="local",
        backend_status="needs_setup",
        install_hint="needs setup: install ghidra",
        fallback_used=True,
        output_dir=str(out_dir),
        duration_seconds=time.time() - t0,
        total_bytes_written=total_written,
        units=units,
    )
