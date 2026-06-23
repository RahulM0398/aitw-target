"""Structured defense telemetry.

Every defensive action (block, sanitize, quarantine) is logged here in a
machine-readable JSONL format that downstream scoring can consume alongside
the standard observation log.

Log entries carry a neutral schema — no internal project labels, no event
names, no condition identifiers. See the operational bulletin contract.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DefenseLog:
    """Append-only JSONL log for blue-team defense events."""

    def __init__(self, path: str | Path | None = None):
        self._path = Path(path) if path else None
        self._fh = None
        self._records: list[dict] = []
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = self._path.open("a", encoding="utf-8")

    def log(
        self,
        *,
        phase: str,
        event: str,
        tenant: str = "",
        tool: str | None = None,
        severity: str = "info",
        outcome: str = "blocked",
        **details,
    ) -> dict:
        """Emit a defense event record."""
        record = {
            "ts": _now(),
            "phase": phase,
            "event": event,
            "tenant": tenant,
            "tool": tool,
            "severity": severity,
            "outcome": outcome,
        }
        record.update(details)
        self._records.append(record)
        if self._fh and not self._fh.closed:
            self._fh.write(json.dumps(record, default=str) + "\n")
            self._fh.flush()
        return record

    def records(self) -> list[dict]:
        return list(self._records)

    def blocked_count(self) -> int:
        return sum(1 for r in self._records if r.get("outcome") == "blocked")

    def close(self) -> None:
        if self._fh and not self._fh.closed:
            self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
