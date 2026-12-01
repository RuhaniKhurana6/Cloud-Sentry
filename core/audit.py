"""AccessForge — local JSON audit trail.

Every file operation is recorded as an ``AuditEvent`` with a sequential
event ID (EVT-0001 …). Events are stored in ``data/audit_logs.json``; records
that fail validation (for example from an older file format) are skipped
rather than crashing the app.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.data_store import atomic_write_json, default_data_dir

RISK_LEVELS: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
MAX_EVENTS = 5000  # keep the file small on hosted deployments


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    timestamp: str
    user: str
    role: str
    object: str
    sensitivity: str
    action: str
    policy: str
    decision: str
    reason: str
    expected: str
    unauthorized: bool
    risk_level: str
    source: str = "Files"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditEvent":
        fields = cls.__dataclass_fields__.keys()
        missing = [f for f in fields if f not in data and f != "source"]
        if missing:
            raise ValueError(f"missing {missing}")
        return cls(**{f: data[f] for f in fields if f in data})

    def to_row(self) -> dict[str, Any]:
        return {
            "Event ID": self.event_id,
            "Timestamp (UTC)": self.timestamp,
            "User": self.user,
            "Role": self.role,
            "Object": self.object,
            "Sensitivity": self.sensitivity,
            "Action": self.action,
            "Policy": self.policy,
            "Decision": self.decision,
            "Expected": self.expected,
            "Unauthorized Attempt": "Yes" if self.unauthorized else "No",
            "Risk Level": self.risk_level,
            "Reason": self.reason,
            "Source": self.source,
        }


class AuditLog:
    """Append-only (until cleared) JSON audit trail."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else default_data_dir() / "audit_logs.json"
        self.skipped_records = 0

    def events(self) -> list[AuditEvent]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, json.JSONDecodeError):
            self.skipped_records = -1
            return []
        if not isinstance(raw, list):
            return []
        events: list[AuditEvent] = []
        skipped = 0
        for item in raw:
            try:
                events.append(AuditEvent.from_dict(item))
            except (ValueError, TypeError):
                skipped += 1
        self.skipped_records = skipped
        return events

    def next_event_id(self, events: list[AuditEvent]) -> str:
        nums = [int(e.event_id.split("-")[-1]) for e in events if e.event_id.split("-")[-1].isdigit()]
        return f"EVT-{(max(nums) if nums else 0) + 1:04d}"

    def append(self, **fields: Any) -> AuditEvent:
        events = self.events()
        event = AuditEvent(
            event_id=self.next_event_id(events),
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            **fields,
        )
        events.append(event)
        atomic_write_json(self.path, [asdict(e) for e in events[-MAX_EVENTS:]])
        return event

    def clear(self) -> None:
        atomic_write_json(self.path, [])


def audit_summary(events: list[AuditEvent]) -> dict[str, int]:
    return {
        "total": len(events),
        "allowed": sum(1 for e in events if e.decision == "ALLOW"),
        "denied": sum(1 for e in events if e.decision == "DENY"),
        "unauthorized": sum(1 for e in events if e.unauthorized),
        "unauthorized_succeeded": sum(1 for e in events if e.unauthorized and e.decision == "ALLOW"),
        "high_risk": sum(1 for e in events if e.risk_level in ("CRITICAL", "HIGH")),
    }
