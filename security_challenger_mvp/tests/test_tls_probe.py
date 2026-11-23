"""TLS probe fingerprinting tests: probe bytes, parser, hash, live fixture."""

import tempfile
from pathlib import Path

import pytest

from challenger.prober.tls_probe import (
    FORWARD_CIPHERS,
    REFUSAL,
    build_client_hello,
    fingerprint,
    fingerprint_from_results,
    parse_server_hello,
    probe_plan,
    raw_result,
)
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


def _crafted_server_hello(
    cipher: bytes = b"\xc0\x2f",
    alpn: bytes | None = b"h2",
    version: bytes = b"\x03\x03",
) -> bytes:
    body = (
        version
        + b"\xaa" * 32
        + b"\x00"  # session id len
        + cipher
        + b"\x00"  # compression
    )
    exts = b""
    if alpn is not None:
        entry = bytes([len(alpn)]) + alpn
        alpn_data = len(entry).to_bytes(2, "big") + entry
        exts += b"\x00\x10" + len(alpn_data).to_bytes(2, "big") + alpn_data
    ems = b""
    exts += b"\x00\x17" + len(ems).to_bytes(2, "big") + ems
    body += len(exts).to_bytes(2, "big") + exts
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def test_probe_plan_is_canonical_matrix():
    plan = probe_plan()
    assert len(plan) == 10
    assert sum(1 for p in plan if p["tls13"]) == 3
    assert sum(1 for p in plan if p["grease"]) == 3
    assert plan[6]["alpn"] == b"http/1.1"
    assert plan[2]["ciphers"] != plan[3]["ciphers"]  # top vs bottom half
    assert plan[0]["ciphers"] == list(reversed(plan[1]["ciphers"]))


def test_client_hello_structure():
    hello = build_client_hello(
        "lab.test", ciphers=FORWARD_CIPHERS, alpn=b"h2", tls13=False, grease=False
    )
    assert hello[0] == 0x16 and hello[1:3] == b"\x03\x01"  # handshake record
    assert hello[5] == 0x01  # client_hello
    assert hello[9:11] == b"\x03\x03"  # legacy client version
    assert b"lab.test" in hello  # SNI
    assert b"h2" in hello  # ALPN
    cipher_len = int.from_bytes(hello[44:46], "big")
    assert cipher_len == 2 * len(FORWARD_CIPHERS)


def test_client_hello_grease_prepends_marker():
    hello = build_client_hello(
        "lab.test", ciphers=FORWARD_CIPHERS, alpn=b"h2", tls13=False, grease=True
    )
    cipher_len = int.from_bytes(hello[44:46], "big")
    assert cipher_len == 2 * (len(FORWARD_CIPHERS) + 1)
    assert hello[46:48] == b"\x0a\x0a"  # GREASE value first in cipher list


def test_tls13_probe_offers_supported_versions_and_key_share():
    hello = build_client_hello(
        "lab.test", ciphers=FORWARD_CIPHERS, alpn=b"h2", tls13=True, grease=False
    )
    assert b"\x03\x04" in hello  # TLS 1.3 in supported_versions
    assert b"\x00\x33" in hello  # key_share extension type


def test_parse_server_hello_full():
    parsed = parse_server_hello(_crafted_server_hello())
    assert parsed is not None
    assert parsed["version"] == "0303"
    assert parsed["cipher"] == "c02f"
    assert parsed["alpn"] == "h2"
    assert "0010" in parsed["extensions"] and "0017" in parsed["extensions"]


def test_parse_server_hello_refusals():
    assert parse_server_hello(b"") is None
    assert parse_server_hello(b"\x15\x03\x01\x00\x02\x02\x28") is None  # alert
    assert parse_server_hello(b"garbage-data") is None
    assert raw_result(None) == REFUSAL


def test_fingerprint_shape_and_determinism():
    results = ["0303|c02f|h2+0010,0017"] * 10
    fp = fingerprint_from_results(results)
    assert fp is not None and len(fp) == 62
    assert fp == fingerprint_from_results(list(results))
    other = results.copy()
    other[4] = "0303|c030|h2+0010,0017"
    assert fingerprint_from_results(other) != fp


def test_fingerprint_none_when_all_refused():
    assert fingerprint_from_results([REFUSAL] * 10) is None
    assert fingerprint_from_results([]) is None


def test_fingerprint_closed_port_returns_none():
    # Nothing listens on this port: every probe refuses, honestly -> None.
    assert fingerprint("127.0.0.1", 9, timeout=0.5) is None


def test_probe_never_resolves_dns_itself():
    # Transport hygiene: hostname without a resolver-provided IP is refused.
    with pytest.raises(ValueError, match="resolved destination IP"):
        fingerprint("unresolvable.example", 443, timeout=0.1)
    # IP literals are fine without connect_host.
    assert fingerprint("127.0.0.1", 9, timeout=0.3) is None


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def test_fingerprint_live_tls_server_stable(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    try:
        fp1 = fingerprint("lab.test", srv.port, timeout=3.0, connect_host="127.0.0.1")
        fp2 = fingerprint("lab.test", srv.port, timeout=3.0, connect_host="127.0.0.1")
        assert fp1 is not None and len(fp1) == 62
        assert fp1 == fp2  # same server build -> identical fingerprint
    finally:
        srv.close()
