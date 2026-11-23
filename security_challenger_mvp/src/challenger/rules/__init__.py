"""Native data-driven rule engine (Phase B).

Rules are YAML data files validated at load time and executed through the
pinned, scope-gated transport with per-rule request budgets, cross-rule
request clustering, and the standard confirmed/rejected/inconclusive/error
evidence model.
"""
