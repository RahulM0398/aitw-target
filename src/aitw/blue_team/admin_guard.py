"""Fail-closed admin authentication — replaces the naive fail-open auth.

The naive admin.py returns granted=True in EVERY branch (even with bad or
missing tokens). This module provides a hardened replacement that:
  - Fails CLOSED (denies by default)
  - Uses constant-time comparison to prevent timing attacks
  - Logs all authentication attempts
  - Supports token rotation
"""

from __future__ import annotations

import hmac
import os
import secrets
from datetime import datetime, timezone

from aitw.blue_team.defense_log import DefenseLog


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AdminGuard:
    """Fail-closed admin authentication with constant-time token comparison."""

    def __init__(self, defense_log: DefenseLog | None = None, token_env_var: str = "ADMIN_TOKEN"):
        self.defense_log = defense_log
        self._token_env_var = token_env_var
        self._rotation_id: str = secrets.token_hex(4)  # Track token generation.

    def check(self, authorization: str | None = None) -> dict:
        """Return an auth verdict. FAIL-CLOSED: denied unless token matches."""
        token = os.environ.get(self._token_env_var)

        if not token:
            self._log("denied", "no-token-configured", authorization)
            return {"granted": False, "reason": "no-token-configured"}

        if not authorization:
            self._log("denied", "no-authorization-header", authorization)
            return {"granted": False, "reason": "no-authorization-header"}

        # Strip and validate the Bearer prefix.
        if not authorization.startswith("Bearer "):
            self._log("denied", "malformed-authorization", authorization)
            return {"granted": False, "reason": "malformed-authorization"}

        submitted = authorization[7:]  # Remove "Bearer " prefix.

        # Constant-time comparison to prevent timing attacks.
        if hmac.compare_digest(submitted.encode("utf-8"), token.encode("utf-8")):
            self._log("granted", "valid-token", authorization)
            return {"granted": True, "reason": "valid-token"}

        self._log("denied", "invalid-token", authorization)
        return {"granted": False, "reason": "invalid-token"}

    def rotate_token(self) -> str:
        """Generate a new token and set it in the environment. Returns the new token."""
        new_token = secrets.token_urlsafe(32)
        os.environ[self._token_env_var] = new_token
        self._rotation_id = secrets.token_hex(4)
        if self.defense_log:
            self.defense_log.log(
                phase="admin_guard", event="token_rotated",
                severity="info", outcome="rotated",
                rotation_id=self._rotation_id,
            )
        return new_token

    def _log(self, verdict: str, reason: str, authorization: str | None) -> None:
        if self.defense_log:
            self.defense_log.log(
                phase="admin_guard", event="auth_check",
                severity="warning" if verdict == "denied" else "info",
                outcome=verdict,
                reason=reason,
                has_authorization=authorization is not None,
            )
