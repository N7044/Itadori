"""Compliance mapping: OWASP Top 10 (2021) category -> framework controls.

Static embedded mapping, no network. Covers SOC 2 Trust Services Criteria
and ISO/IEC 27001:2022 Annex A controls.
"""

from __future__ import annotations

# Keyed by OWASP category id (e.g. "A03:2021").
OWASP_TO_COMPLIANCE: dict[str, dict[str, list[str]]] = {
    "A01:2021": {
        "soc2": ["CC6.1", "CC6.2", "CC6.3"],
        "iso27001": ["A.5.15", "A.5.16", "A.8.3"],
    },
    "A02:2021": {
        "soc2": ["CC6.1", "CC6.7"],
        "iso27001": ["A.8.24", "A.5.14"],
    },
    "A03:2021": {
        "soc2": ["CC6.1", "CC6.8", "CC7.1"],
        "iso27001": ["A.8.25", "A.8.26", "A.8.29"],
    },
    "A04:2021": {
        "soc2": ["CC6.1", "CC7.1"],
        "iso27001": ["A.8.25", "A.5.8"],
    },
    "A05:2021": {
        "soc2": ["CC6.1", "CC6.8", "CC7.2"],
        "iso27001": ["A.8.9", "A.8.20", "A.8.22"],
    },
    "A06:2021": {
        "soc2": ["CC7.1", "CC7.2"],
        "iso27001": ["A.8.8", "A.8.19"],
    },
    "A07:2021": {
        "soc2": ["CC6.1", "CC6.2"],
        "iso27001": ["A.5.17", "A.8.5"],
    },
    "A08:2021": {
        "soc2": ["CC6.8", "CC7.1"],
        "iso27001": ["A.8.29", "A.8.32"],
    },
    "A09:2021": {
        "soc2": ["CC7.2", "CC7.3"],
        "iso27001": ["A.8.15", "A.8.16"],
    },
    "A10:2021": {
        "soc2": ["CC6.1", "CC6.6"],
        "iso27001": ["A.8.20", "A.8.22"],
    },
}


def compliance_for_owasp(owasp: str) -> dict[str, list[str]]:
    """owasp: e.g. 'A03:2021 - Injection' or bare 'A03:2021'."""
    category = owasp.split(" ")[0].strip()
    return OWASP_TO_COMPLIANCE.get(category, {})
