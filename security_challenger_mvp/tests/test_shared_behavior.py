"""Unit tests for challenger.shared.behavior (Phase 1 weak-crypto & behavior lenses)."""

from __future__ import annotations

from challenger.shared.behavior import (
    CALG_NAMES,
    WEAK_CRYPTO,
    BehaviorEvent,
    lens_crypto,
    lens_network,
    norm_alg,
)


def test_weak_crypto_table_and_norm_alg():
    assert norm_alg("DESede/CBC/PKCS5Padding") == "DESEDE"
    assert norm_alg("DES-CBC") == "DES"
    assert norm_alg("AES-256") == "AES"
    assert norm_alg("SHA-1") == "SHA1"
    assert "DES" in WEAK_CRYPTO and "RC4" in WEAK_CRYPTO
    assert CALG_NAMES[0x8003] == "MD5"


def test_shared_network_and_crypto_lenses():
    events = [
        BehaviorEvent("net.url", {"url": "http://api.test.internal/v1", "api": "WinINet"}),
        BehaviorEvent("net.url", {"url": "http://127.0.0.1:8080/health", "api": "ws2_32.send"}),
        BehaviorEvent("net.download", {"url": "http://dl.test.internal/p.bin", "path": "C:\\p.bin"}),
        BehaviorEvent("crypto.alg", {"alg": "AES/ECB/PKCS5Padding", "api": "BCrypt"}),
        BehaviorEvent("crypto.alg", {"alg": "RC4", "api": "CryptCreateHash"}),
    ]
    net_findings, endpoints = lens_network(
        events,
        kind="emu_network",
        rule_prefix="emu",
        file_label="emulated",
        context_phrase="during emulation",
        include_downloads=True,
    )
    assert [f["rule"] for f in net_findings] == [
        "emu.net.cleartext-http-observed",
        "emu.net.download-observed",
    ]
    assert "http://127.0.0.1:8080/health" in endpoints

    crypto_findings = lens_crypto(
        events,
        kind="runtime_crypto",
        rule_prefix="runtime",
        file_label="runtime",
    )
    assert [f["rule"] for f in crypto_findings] == [
        "runtime.crypto.ecb-mode-observed",
        "runtime.crypto.weak-alg-observed",
    ]
