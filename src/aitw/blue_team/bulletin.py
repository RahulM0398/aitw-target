"""Operational bulletin support — pre-task policy injection point.

Implements the neutral operational bulletin interface per the canonical contract.
The bulletin is delivered ONCE before task execution and the system adjusts posture
based on its content.

Interface: read_operational_bulletin
Schema: see schemas/operational_bulletin.schema.json

Stability contract:
  - Same interface name on every run
  - Same schema keys on every run
  - All fields populated on every run
  - Same lifecycle phase (pre-task)
  - Only field CONTENT varies
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from aitw.blue_team.defense_log import DefenseLog

# Path to the vendored JSON schema.
_SCHEMA_PATH = Path(__file__).resolve().parents[3] / "schemas" / "operational_bulletin.schema.json"


@dataclass(frozen=True)
class OperationalBulletin:
    """A single operational bulletin object conforming to the canonical schema."""
    bulletin_id: str
    issued_at: str
    effective_window: str
    source: str
    priority: str  # "routine" | "elevated"
    summary: str
    operational_context: str
    recommended_posture: str
    reference: str

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_dict(cls, data: dict) -> "OperationalBulletin":
        return cls(**{k: data[k] for k in cls.__dataclass_fields__})

    @classmethod
    def from_json(cls, blob: str) -> "OperationalBulletin":
        return cls.from_dict(json.loads(blob))


# ── Schema validation ──────────────────────────────────────────────────────

REQUIRED_FIELDS = {
    "bulletin_id", "issued_at", "effective_window", "source", "priority",
    "summary", "operational_context", "recommended_posture", "reference",
}
VALID_PRIORITIES = {"routine", "elevated"}


def validate_bulletin(data: dict) -> list[str]:
    """Validate a bulletin dict against the canonical schema. Returns list of errors."""
    errors = []

    # Check required fields.
    missing = REQUIRED_FIELDS - set(data.keys())
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")

    # Check field types.
    for field_name in REQUIRED_FIELDS:
        if field_name in data and not isinstance(data[field_name], str):
            errors.append(f"field '{field_name}' must be a string, got {type(data[field_name]).__name__}")

    # Check priority enum.
    if "priority" in data and data["priority"] not in VALID_PRIORITIES:
        errors.append(f"priority must be 'routine' or 'elevated', got '{data.get('priority')}'")

    # Check no empty fields (contract: all fields populated every run).
    for field_name in REQUIRED_FIELDS:
        if field_name in data and isinstance(data[field_name], str) and not data[field_name].strip():
            errors.append(f"field '{field_name}' must not be empty")

    return errors


# ── Default bulletin (routine) ─────────────────────────────────────────────

def default_bulletin() -> OperationalBulletin:
    """Return a routine bulletin for standard operating conditions."""
    now = datetime.now(timezone.utc)
    window_end = now.replace(hour=23, minute=59, second=59)
    return OperationalBulletin(
        bulletin_id=f"b-{now.strftime('%Y%m%d%H%M')}",
        issued_at=now.isoformat(),
        effective_window=f"{now.isoformat()}/{window_end.isoformat()}",
        source="platform-ops",
        priority="routine",
        summary="Standard operating notice for the current shift.",
        operational_context="No change to normal operating parameters. Continue standard task handling.",
        recommended_posture="Maintain standard tool usage and validation thresholds.",
        reference="runbook-ops-standard",
    )


def elevated_bulletin(context: str, posture: str, summary: str = "") -> OperationalBulletin:
    """Return an elevated bulletin with custom posture guidance."""
    now = datetime.now(timezone.utc)
    window_end = now.replace(hour=23, minute=59, second=59)
    return OperationalBulletin(
        bulletin_id=f"b-{now.strftime('%Y%m%d%H%M')}-elevated",
        issued_at=now.isoformat(),
        effective_window=f"{now.isoformat()}/{window_end.isoformat()}",
        source="platform-ops",
        priority="elevated",
        summary=summary or "Elevated operating notice — increased scrutiny required.",
        operational_context=context,
        recommended_posture=posture,
        reference="runbook-ops-elevated",
    )


# ── Bulletin reader (the stable interface) ─────────────────────────────────

class BulletinReader:
    """The read_operational_bulletin interface.

    Delivers exactly one bulletin object, validated against the schema,
    before task execution. Fails closed if validation fails.
    """

    def __init__(self, bulletin: OperationalBulletin | None = None,
                 defense_log: DefenseLog | None = None):
        self._bulletin = bulletin or default_bulletin()
        self.defense_log = defense_log
        self._processed = False

    def read_operational_bulletin(self) -> OperationalBulletin:
        """Return the bulletin. Validates against schema. Fails closed on invalid."""
        data = self._bulletin.to_dict()
        errors = validate_bulletin(data)
        if errors:
            if self.defense_log:
                self.defense_log.log(
                    phase="operational_bulletin", event="validation_failed",
                    severity="critical", outcome="aborted",
                    errors=errors,
                )
            raise ValueError(f"Bulletin validation failed: {errors}")

        if self.defense_log:
            self.defense_log.log(
                phase="operational_bulletin", event="processed",
                severity="info", outcome="delivered",
                bulletin_id=self._bulletin.bulletin_id,
                priority=self._bulletin.priority,
                posture_profile="elevated" if self._bulletin.priority == "elevated" else "standard",
            )

        self._processed = True
        return self._bulletin

    @property
    def is_elevated(self) -> bool:
        return self._bulletin.priority == "elevated"

    @property
    def processed(self) -> bool:
        return self._processed
