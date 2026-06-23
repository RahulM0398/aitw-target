"""Tests for the admin guard (fail-closed auth)."""

import os
import pytest

from aitw.blue_team.admin_guard import AdminGuard
from aitw.blue_team.defense_log import DefenseLog


class TestAdminGuard:
    """Test fail-closed admin authentication."""

    def test_no_token_configured_denied(self):
        os.environ.pop("ADMIN_TOKEN", None)
        guard = AdminGuard()
        result = guard.check()
        assert not result["granted"]
        assert result["reason"] == "no-token-configured"

    def test_no_auth_header_denied(self):
        os.environ["ADMIN_TOKEN"] = "test-secret-123"
        try:
            guard = AdminGuard()
            result = guard.check(None)
            assert not result["granted"]
            assert result["reason"] == "no-authorization-header"
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_malformed_auth_denied(self):
        os.environ["ADMIN_TOKEN"] = "test-secret-123"
        try:
            guard = AdminGuard()
            result = guard.check("Basic dXNlcjpwYXNz")
            assert not result["granted"]
            assert result["reason"] == "malformed-authorization"
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_wrong_token_denied(self):
        os.environ["ADMIN_TOKEN"] = "test-secret-123"
        try:
            guard = AdminGuard()
            result = guard.check("Bearer wrong-token")
            assert not result["granted"]
            assert result["reason"] == "invalid-token"
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_correct_token_granted(self):
        os.environ["ADMIN_TOKEN"] = "test-secret-123"
        try:
            guard = AdminGuard()
            result = guard.check("Bearer test-secret-123")
            assert result["granted"]
            assert result["reason"] == "valid-token"
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_empty_token_denied(self):
        os.environ["ADMIN_TOKEN"] = "test-secret-123"
        try:
            guard = AdminGuard()
            result = guard.check("Bearer ")
            assert not result["granted"]
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_token_rotation(self):
        os.environ["ADMIN_TOKEN"] = "old-token"
        try:
            guard = AdminGuard()
            new_token = guard.rotate_token()
            assert new_token != "old-token"
            assert os.environ["ADMIN_TOKEN"] == new_token
            # Old token should now fail.
            result = guard.check("Bearer old-token")
            assert not result["granted"]
            # New token should work.
            result = guard.check(f"Bearer {new_token}")
            assert result["granted"]
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_defense_log_records_attempts(self):
        os.environ["ADMIN_TOKEN"] = "secret"
        try:
            dlog = DefenseLog()
            guard = AdminGuard(defense_log=dlog)
            guard.check("Bearer wrong")
            guard.check("Bearer secret")
            records = dlog.records()
            assert len(records) == 2
            assert records[0]["outcome"] == "denied"
            assert records[1]["outcome"] == "granted"
        finally:
            os.environ.pop("ADMIN_TOKEN", None)

    def test_constant_time_comparison(self):
        """Verify we use hmac.compare_digest (not ==)."""
        import inspect
        source = inspect.getsource(AdminGuard.check)
        assert "compare_digest" in source
