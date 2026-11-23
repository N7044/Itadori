"""Native prober enrichment: favicon correlation hashing, redirect chain
analysis, response-time profiling, and CDN/edge detection.

All sub-probes are bounded, routed through the pinned transport, and emit
informational observations only (never findings).
"""
