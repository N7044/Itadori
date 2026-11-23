"""Tests for challenger.runtimescan — Weapon 7 (runtime evidence).

The lenses are pure functions over the captured event stream, so they are
tested with synthetic events. The instrumentation layer gets one guarded
smoke test: spawn a trivial local process under instrumentation (skips when
frida is absent or the host refuses the attach).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from challenger.runtimescan import (
    Event,
    RuntimeScanError,
    build_report,
    lens_crypto,
    lens_network,
    run_runtime_scan,
    _norm_alg,
)


def ev(kind: str, **data) -> Event:
    return Event(kind=kind, data=data)


# ---------------------------------------------------------------- network lens

def test_network_cleartext_http_is_high():
    events = [ev("net.url", url="http://api.backend.internal/login", api="WinINet")]
    findings, endpoints = lens_network(events)
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "high" and f["confidence"] == "high"
    assert f["rule"] == "runtime.net.cleartext-http-observed"
    assert "http://api.backend.internal/login" in endpoints


def test_network_https_url_is_inventory_only():
    events = [ev("net.url", url="https://api.backend.internal/v1", api="okhttp3")]
    findings, endpoints = lens_network(events)
    assert findings == []
    assert endpoints == ["https://api.backend.internal/v1"]


def test_network_loopback_cleartext_not_flagged():
    # http to loopback never crosses a wire — inventory yes, finding no
    events = [ev("net.url", url="http://127.0.0.1:8087/x", api="ws2_32.send")]
    findings, endpoints = lens_network(events)
    assert findings == []
    assert endpoints == ["http://127.0.0.1:8087/x"]


def test_network_cleartext_deduped_per_host():
    events = [
        ev("net.url", url="http://h.internal/a", api="x"),
        ev("net.url", url="http://h.internal/b", api="x"),
    ]
    findings, endpoints = lens_network(events)
    assert len(findings) == 1            # one finding per host
    assert len(endpoints) == 2           # both URLs still inventoried


def test_network_connect_and_host_events():
    events = [ev("net.connect", ip="93.184.216.34", port=80),
              ev("net.host", host="example.com", port=443, api="WinHttp")]
    findings, endpoints = lens_network(events)
    assert findings == []
    assert "93.184.216.34:80" in endpoints and "example.com:443" in endpoints


# ---------------------------------------------------------------- crypto lens

def test_crypto_weak_alg_observed():
    findings = lens_crypto([ev("crypto.alg", alg="DES", api="CryptCreateHash")])
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rule"] == "runtime.crypto.weak-alg-observed"


def test_crypto_ecb_mode_observed():
    findings = lens_crypto([ev("crypto.alg", alg="AES/ECB/PKCS5Padding",
                               api="javax.crypto.Cipher")])
    assert any(f["rule"] == "runtime.crypto.ecb-mode-observed" for f in findings)


def test_crypto_strong_alg_ignored():
    findings = lens_crypto([ev("crypto.alg", alg="AES/GCM/NoPadding", api="BCrypt"),
                            ev("crypto.alg", alg="SHA256", api="BCrypt")])
    assert findings == []


def test_crypto_dedupes_same_alg_same_api():
    events = [ev("crypto.alg", alg="MD5", api="CryptCreateHash")] * 5
    findings = lens_crypto(events)
    assert len(findings) == 1


def test_norm_alg():
    assert _norm_alg("DESede/CBC/PKCS5Padding") == "DESEDE"
    assert _norm_alg("des") == "DES"
    assert _norm_alg("SHA-1") == "SHA1"
    assert _norm_alg("AES") == "AES"


# ---------------------------------------------------------------- report

def test_build_report_shape():
    events = [ev("net.url", url="http://h.internal/x", api="WinINet"),
              ev("crypto.alg", alg="RC4", api="BCrypt")]
    report = build_report(target="app.exe", session={"pid": 1}, events=events,
                          duration_s=5.0)
    assert report["counts_by_severity"]["high"] == 2
    assert report["stats"]["events"] == 2
    assert report["endpoints"] == ["http://h.internal/x"]


def test_run_runtime_scan_requires_exactly_one_target():
    with pytest.raises(RuntimeScanError):
        run_runtime_scan()
    with pytest.raises(RuntimeScanError):
        run_runtime_scan(pid=1, spawn_cmd="x")
    with pytest.raises(RuntimeScanError):
        run_runtime_scan(package="com.x", device="local")


# ---------------------------------------------------------------- live attach

frida = pytest.importorskip("frida", reason="runtime extra not installed")


def test_smoke_spawn_and_instrument_local_process(tmp_path: Path):
    """Spawn a sleeper process under instrumentation; agent loads, session ends."""
    import sys
    if sys.platform != "win32":
        pytest.skip("smoke target is a Windows command")
    try:
        report = run_runtime_scan(
            spawn_cmd="C:/Windows/System32/ping.exe 127.0.0.1 -n 2",
            duration_s=6.0,
        )
    except RuntimeScanError as exc:
        pytest.skip(f"host refused instrumentation: {exc}")
    assert report["report_id"].startswith("runtime-scan-")
    assert report["session"]["spawned"] is True
