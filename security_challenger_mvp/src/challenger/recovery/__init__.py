"""Code & pseudocode recovery backends feeding Challenger's repo-scan engine."""

from __future__ import annotations

from challenger.recovery.asar import beautify_js, recover_asar
from challenger.recovery.dotnet_backend import probe_ilspy, recover_dotnet
from challenger.recovery.jadx_backend import probe_jadx, recover_jadx
from challenger.recovery.native_backend import apply_reachability, probe_ghidra, recover_native
from challenger.recovery.pyinstaller_backend import probe_pycdc, recover_pyinstaller
from challenger.recovery.base import (
    BackendStatus,
    EXPORT_AUTH_NOTICE,
    ExportAuthorizationError,
    RecoveryError,
    RecoveryLimits,
    RecoveryManifest,
    RecoverySandboxError,
    RecoveredUnit,
    SCOPE_DISCLOSURES,
    build_coverage_summary,
    detect,
    export_recovered_tree,
    feed_recovered_tree,
    probe_tool,
    run_sandboxed_subprocess,
    safe_extract_zip,
    sha256_file,
    validate_relpath,
)

__all__ = [
    "apply_reachability",
    "beautify_js",
    "probe_ghidra",
    "probe_ilspy",
    "probe_jadx",
    "probe_pycdc",
    "recover_asar",
    "recover_dotnet",
    "recover_jadx",
    "recover_native",
    "recover_pyinstaller",
    "BackendStatus",
    "EXPORT_AUTH_NOTICE",
    "ExportAuthorizationError",
    "RecoveryError",
    "RecoveryLimits",
    "RecoveryManifest",
    "RecoverySandboxError",
    "RecoveredUnit",
    "SCOPE_DISCLOSURES",
    "build_coverage_summary",
    "detect",
    "export_recovered_tree",
    "feed_recovered_tree",
    "probe_tool",
    "run_sandboxed_subprocess",
    "safe_extract_zip",
    "sha256_file",
    "validate_relpath",
]
