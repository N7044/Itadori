from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class AuditEvent:
    """Audit event with a strictly allowlisted set of telemetry fields.

    SECURITY INVARIANT:
    This dataclass must NEVER include headers, bodies, cookies, or arbitrary query payloads.
    Only these 8 predefined fields are allowed.
    """

    timestamp: str
    event_type: str
    hostname: str
    port: int
    pinned_ip: str
    decision: str
    reason_code: str | None = None
    status_code: int | None = None


class AuditLog:
    """In-memory append-only log storing strictly allowlisted audit events."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(
        self,
        event_type: str,
        hostname: str,
        port: int,
        pinned_ip: str,
        decision: str,
        reason_code: str | None = None,
        status_code: int | None = None,
        timestamp: str | None = None,
    ) -> AuditEvent:
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).isoformat()
        evt = AuditEvent(
            timestamp=timestamp,
            event_type=event_type,
            hostname=hostname,
            port=port,
            pinned_ip=pinned_ip,
            decision=decision,
            reason_code=reason_code,
            status_code=status_code,
        )
        self.events.append(evt)
        return evt
