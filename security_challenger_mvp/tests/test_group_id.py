"""Phase 2 tests for derived group_id and cross-weapon mission.fuse() deduplication."""

from __future__ import annotations

from challenger import mission as M
from challenger.fingerprint import compute_fingerprint
from challenger.shared.findings import compute_group_id
from challenger.shared.reports import tally_findings


def test_fingerprint_untouched_and_group_id_derived():
    fp_before = compute_fingerprint(
        check="xss",
        rule_id="xss.reflected",
        target_origin="https://example.com",
        reason_code="RXSS_REFLECTED",
        stable_key="q",
    )
    f = {
        "kind": "sink",
        "rule": "sink.py.eval",
        "file": "app.py",
        "line": 12,
        "excerpt": "eval(user_input)",
    }
    gid = compute_group_id(f)
    assert gid.startswith("grp-")
    assert len(gid) == 20
    assert gid == compute_group_id(dict(f))

    fp_after = compute_fingerprint(
        check="xss",
        rule_id="xss.reflected",
        target_origin="https://example.com",
        reason_code="RXSS_REFLECTED",
        stable_key="q",
    )
    assert fp_before == fp_after


def test_cross_weapon_equivalences_share_group_id():
    # 1. Secrets across repo / git / rev match by (rule, sha256)
    s1 = {"kind": "secret", "rule": "aws-access-key-id", "file": "a.py", "line": 1, "sha256": "f" * 64}
    s2 = {"kind": "secret", "rule": "aws-access-key-id", "file": "b.py", "line": 0, "sha256": "f" * 64}
    assert compute_group_id(s1) == compute_group_id(s2)

    # 2. Cleartext HTTP across static (desktop/rev/apk/ipa) and observed (emu/runtime)
    h_desk = {"kind": "endpoint", "rule": "desktop.endpoint.cleartext-http", "file": "strings", "line": 0, "excerpt": "http://c2.example/beacon/"}
    h_rev = {"kind": "endpoint", "rule": "rev.endpoint.cleartext-http", "file": "strings", "line": 0, "excerpt": "http://c2.example/beacon"}
    h_emu = {"kind": "emu_network", "rule": "emu.net.cleartext-http-observed", "file": "emulated", "line": 0, "excerpt": "connect http://c2.example/beacon"}
    h_rt = {"kind": "net", "rule": "runtime.net.cleartext-http-observed", "file": "", "line": 0, "excerpt": "http://c2.example/beacon"}
    h_other = {"kind": "endpoint", "rule": "desktop.endpoint.cleartext-http", "file": "strings", "line": 0, "excerpt": "http://other.example/x"}
    assert len({compute_group_id(x) for x in (h_desk, h_rev, h_emu, h_rt)}) == 1
    assert compute_group_id(h_other) != compute_group_id(h_desk)

    # 3. Hardcoded / observed IP
    ip1 = {"kind": "endpoint", "rule": "apk.endpoint.hardcoded-ip", "file": "dex", "line": 0, "excerpt": "203.0.113.42"}
    ip2 = {"kind": "endpoint", "rule": "rev.endpoint.hardcoded-ip", "file": "strings", "line": 0, "excerpt": "203.0.113.42"}
    ip3 = {"kind": "endpoint", "rule": "rev.endpoint.hardcoded-ip", "file": "strings", "line": 0, "excerpt": "198.51.100.1"}
    assert compute_group_id(ip1) == compute_group_id(ip2)
    assert compute_group_id(ip1) != compute_group_id(ip3)

    # 4. Weak crypto across rev / emu / mobile
    c_rev = {"kind": "crypto", "rule": "rev.crypto.md5", "file": "", "line": 0, "excerpt": "MD5 T-table constants"}
    c_emu = {"kind": "emu_crypto", "rule": "emu.crypto.weak-alg-observed", "file": "emulated", "line": 0, "excerpt": "CryptCreateHash alg=MD5"}
    c_apk = {"kind": "api_sink", "rule": "apk.api.weak-hash-md5", "file": "dex-strings/classes.dex", "line": 0, "excerpt": "MessageDigest.getInstance(\"MD5\")"}
    c_rc4 = {"kind": "emu_crypto", "rule": "emu.crypto.weak-alg-observed", "file": "emulated", "line": 0, "excerpt": "RC4"}
    assert len({compute_group_id(x) for x in (c_rev, c_emu, c_apk)}) == 1
    assert compute_group_id(c_rc4) != compute_group_id(c_rev)

    # 5. Binary sinks across desktop / deep / emu
    inj_desk = {"kind": "import_sink", "rule": "desktop.imports.process-injection", "file": "sample_win.exe", "line": 0, "excerpt": "CreateRemoteThread"}
    inj_deep = {"kind": "deep_sink", "rule": "deep.sink.process-injection", "file": "sample_win.exe", "line": 0, "excerpt": "CreateRemoteThread callers=[0x401000]"}
    inj_emu = {"kind": "emu_inject", "rule": "emu.inject.process-injection", "file": "emulated", "line": 0, "excerpt": "WriteProcessMemory"}
    sh_deep = {"kind": "deep_sink", "rule": "deep.sink.shell-exec", "file": "sample_win.exe", "line": 0, "excerpt": "system"}
    assert len({compute_group_id(x) for x in (inj_desk, inj_deep, inj_emu)}) == 1
    assert compute_group_id(sh_deep) != compute_group_id(inj_deep)

    # 6. Distinct source locations stay distinct
    s_a = {"kind": "sink", "rule": "sink.py.eval", "file": "a.py", "line": 3, "excerpt": "eval(x)"}
    s_b = {"kind": "sink", "rule": "sink.py.eval", "file": "b.py", "line": 9, "excerpt": "eval(y)"}
    assert compute_group_id(s_a) != compute_group_id(s_b)


def test_mission_fuse_merges_non_secret_cross_weapon_duplicates():
    fused = M.fuse({
        "desktop-scan": {
            "findings": [
                {
                    "kind": "import_sink",
                    "rule": "desktop.imports.process-injection",
                    "severity": "medium",
                    "confidence": "medium",
                    "description": "Imports CreateRemoteThread",
                    "file": "sample_win.exe",
                    "line": 0,
                    "excerpt": "CreateRemoteThread",
                    "status": "candidate",
                },
                {
                    "kind": "endpoint",
                    "rule": "desktop.endpoint.cleartext-http",
                    "severity": "low",
                    "confidence": "high",
                    "description": "Cleartext HTTP",
                    "file": "strings",
                    "line": 0,
                    "excerpt": "http://c2.example/beacon",
                    "status": "candidate",
                },
            ],
            "endpoints": ["http://c2.example/beacon"],
        },
        "deep-scan": {
            "findings": [
                {
                    "kind": "deep_sink",
                    "rule": "deep.sink.process-injection",
                    "severity": "high",
                    "confidence": "high",
                    "description": "Reachable CreateRemoteThread",
                    "file": "sample_win.exe",
                    "line": 0,
                    "excerpt": "CreateRemoteThread",
                    "status": "candidate",
                }
            ],
            "endpoints": [],
        },
        "emu-scan": {
            "findings": [
                {
                    "kind": "emu_network",
                    "rule": "emu.net.cleartext-http-observed",
                    "severity": "high",
                    "confidence": "high",
                    "description": "Observed cleartext HTTP",
                    "file": "emulated",
                    "line": 0,
                    "excerpt": "http://c2.example/beacon",
                    "status": "confirmed",
                }
            ],
            "endpoints": ["http://c2.example/beacon"],
        },
    })

    assert len(fused["findings"]) == 2
    by_rule = {f["rule"]: f for f in fused["findings"]}

    inj = by_rule["desktop.imports.process-injection"]
    assert inj["group_id"].startswith("grp-")
    assert sorted(inj["corroborated_by"]) == ["deep-scan", "desktop-scan"]
    assert inj["severity"] == "high"

    http = by_rule["desktop.endpoint.cleartext-http"]
    assert http["group_id"].startswith("grp-")
    assert sorted(http["corroborated_by"]) == ["desktop-scan", "emu-scan"]
    assert http["severity"] == "high"


def test_tally_findings_attaches_group_id():
    items = [
        {"severity": "high", "kind": "endpoint", "rule": "desktop.endpoint.cleartext-http", "file": "strings", "line": 0, "excerpt": "http://a.example"},
    ]
    tally_findings(items)
    assert items[0]["group_id"].startswith("grp-")
