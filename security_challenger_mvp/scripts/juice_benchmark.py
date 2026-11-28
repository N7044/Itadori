"""Read-only benchmark helper for querying OWASP Juice Shop solved challenges.

Performs a single HTTP GET to http://localhost:3000/api/Challenges and prints
solved vs total challenge counts along with the solved challenge names. Does
not send any attack payloads or modify server state.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request


DEFAULT_CHALLENGES_URL = "http://localhost:3000/api/Challenges"


def fetch_challenges(url: str = DEFAULT_CHALLENGES_URL, *, timeout: float = 10.0) -> list[dict]:
    """Fetch challenge status objects from a running Juice Shop instance."""
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Unexpected HTTP status {resp.status} from {url}")
        raw = resp.read().decode("utf-8", errors="replace")
    payload = json.loads(raw)
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        return [item for item in payload["data"] if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    raise RuntimeError(f"Unexpected JSON schema from {url}: {type(payload).__name__}")


def summarize_challenges(items: list[dict]) -> dict:
    """Return solved/total counts and sorted solved challenge metadata."""
    solved = [
        {
            "name": str(c.get("name") or c.get("key") or "<unnamed>"),
            "key": c.get("key"),
            "category": c.get("category"),
            "difficulty": c.get("difficulty"),
        }
        for c in items
        if c.get("solved") is True
    ]
    solved.sort(key=lambda item: item["name"].lower())
    return {
        "total_count": len(items),
        "solved_count": len(solved),
        "solved": solved,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only reader for OWASP Juice Shop /api/Challenges state."
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_CHALLENGES_URL,
        help=f"Challenges API endpoint (default: {DEFAULT_CHALLENGES_URL})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10.0)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write JSON summary",
    )
    args = parser.parse_args(argv)

    try:
        items = fetch_challenges(args.url, timeout=args.timeout)
    except urllib.error.URLError as exc:
        print(f"ERROR: Could not reach {args.url}: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: Failed to read {args.url}: {exc}", file=sys.stderr)
        return 1

    summary = summarize_challenges(items)
    summary["url"] = args.url

    print(f"Solved: {summary['solved_count']} / {summary['total_count']}")
    for entry in summary["solved"]:
        diff = f" [lvl {entry['difficulty']}]" if entry.get("difficulty") is not None else ""
        cat = f" ({entry['category']})" if entry.get("category") else ""
        print(f"  - {entry['name']}{cat}{diff}")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
