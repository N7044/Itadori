from typing import Protocol
import re
import socket
import subprocess


class Resolver(Protocol):
    """Protocol for hostname resolution returning IP address strings, TXT records, and CNAMEs."""

    def resolve(self, hostname: str, port: int) -> list[str]:
        ...

    def resolve_txt(self, hostname: str) -> list[str]:
        ...

    def resolve_cname(self, hostname: str) -> str | None:
        ...


class SystemResolver:
    """Production DNS resolver utilizing socket.getaddrinfo and system DNS utilities.

    CRITICAL ARCHITECTURAL CONSTRAINT:
    This is the ONLY place in src/ permitted to call socket.getaddrinfo or perform DNS resolution.
    """

    def resolve(self, hostname: str, port: int) -> list[str]:
        results = socket.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
        ips: list[str] = []
        for res in results:
            ip = res[4][0]
            if ip not in ips:
                ips.append(ip)
        return ips

    def resolve_txt(self, hostname: str) -> list[str]:
        """Resolve DNS TXT records for a hostname."""
        proc = subprocess.run(
            ["nslookup", "-type=TXT", hostname],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        raw = proc.stdout or ""
        combined_err = f"{raw}\n{proc.stderr or ''}".lower()
        records: list[str] = []
        for match in re.finditer(r'"([^"\r\n]+)"', raw):
            val = match.group(1).strip()
            if val and val not in records:
                records.append(val)
        if not records and any(
            marker in combined_err
            for marker in ("timed out", "server failed", "no servers could be reached", "connection refused")
        ):
            raise RuntimeError(f"DNS TXT lookup failed for '{hostname}': transient resolver error")
        return records

    def resolve_cname(self, hostname: str) -> str | None:
        """Resolve DNS CNAME record for a hostname."""
        try:
            proc = subprocess.run(
                ["nslookup", "-type=CNAME", hostname],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            raw = proc.stdout
            m = re.search(r"canonical name\s*=\s*(\S+)", raw, re.IGNORECASE)
            if m:
                return m.group(1).rstrip(".")
            return None
        except Exception:
            return None


class FakeResolver:
    """Configurable test resolver that tracks calls per hostname."""

    def __init__(
        self,
        answers: dict[str, list[str]] | None = None,
        txt_answers: dict[str, list[str]] | None = None,
        cname_answers: dict[str, str | None] | None = None,
    ) -> None:
        self._answers: dict[str, list[str]] = dict(answers or {})
        self._txt_answers: dict[str, list[str]] = dict(txt_answers or {})
        self._cname_answers: dict[str, str | None] = dict(cname_answers or {})
        self._calls: dict[str, int] = {}
        self._txt_calls: dict[str, int] = {}
        self._cname_calls: dict[str, int] = {}

    def set_answers(self, hostname: str, ips: list[str]) -> None:
        self._answers[hostname] = list(ips)

    def set_txt_answers(self, hostname: str, records: list[str]) -> None:
        self._txt_answers[hostname] = list(records)

    def set_cname_answers(self, hostname: str, cname: str | None) -> None:
        self._cname_answers[hostname] = cname

    def calls_for(self, host: str) -> int:
        return self._calls.get(host, 0)

    def resolve(self, hostname: str, port: int) -> list[str]:
        self._calls[hostname] = self._calls.get(hostname, 0) + 1
        if hostname not in self._answers:
            raise RuntimeError(f"FakeResolver has no configured answers for hostname '{hostname}'")
        return list(self._answers[hostname])

    def resolve_txt(self, hostname: str) -> list[str]:
        self._txt_calls[hostname] = self._txt_calls.get(hostname, 0) + 1
        return list(self._txt_answers.get(hostname, []))

    def resolve_cname(self, hostname: str) -> str | None:
        self._cname_calls[hostname] = self._cname_calls.get(hostname, 0) + 1
        return self._cname_answers.get(hostname, None)

