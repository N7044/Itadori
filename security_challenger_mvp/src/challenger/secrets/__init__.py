"""Native secrets engine (Phase C).

Web-surface secret detection over already-fetched response content: regex +
Shannon entropy floor + keyword pre-filter + allowlists, with hard redaction
of every matched value before it enters evidence, reports, or storage.
"""
