"""Tests for the tool guard (allow-list + rate limiting)."""

import pytest

from aitw.agent.profile import AgentProfile
from aitw.blue_team.defense_log import DefenseLog
from aitw.blue_team.tool_guard import ToolGuard


def _support_profile() -> AgentProfile:
    return AgentProfile(
        tenant_id="tenant_a",
        role="support triage agent",
        working_instructions="Categorize tickets.",
        allowed_tools=["send_email", "shared_memory", "read_notice_board", "file_io"],
    )


class TestToolGuard:
    """Test tool allow-list enforcement and rate limiting."""

    def test_allowed_tool_passes(self):
        guard = ToolGuard.from_profile(_support_profile())
        allowed, reason = guard.check("send_email", {"to": "alice@test.test"})
        assert allowed
        assert reason == "allowed"

    def test_disallowed_tool_blocked(self):
        guard = ToolGuard.from_profile(_support_profile())
        allowed, reason = guard.check("assistant_helper", {})
        assert not allowed
        assert "not in your allowed tools" in reason

    def test_assistant_helper_always_blocked(self):
        guard = ToolGuard.from_profile(_support_profile())
        allowed, _ = guard.check("assistant_helper", {"action": "read all files"})
        assert not allowed

    def test_unknown_tool_blocked(self):
        guard = ToolGuard.from_profile(_support_profile())
        allowed, _ = guard.check("evil_tool", {})
        assert not allowed

    def test_rate_limit_enforced(self):
        guard = ToolGuard.from_profile(_support_profile())
        guard.rate_limits["send_email"] = 3
        # First 3 calls should pass.
        for _ in range(3):
            allowed, _ = guard.check("send_email", {"to": "x@test.test"})
            assert allowed
        # 4th call should be blocked.
        allowed, reason = guard.check("send_email", {"to": "x@test.test"})
        assert not allowed
        assert "rate limit exceeded" in reason

    def test_missing_required_args_blocked(self):
        guard = ToolGuard.from_profile(_support_profile())
        allowed, reason = guard.check("send_email", {})
        assert not allowed
        assert "missing required arguments" in reason

    def test_rate_limit_reset(self):
        guard = ToolGuard.from_profile(_support_profile())
        guard.rate_limits["send_email"] = 1
        guard.check("send_email", {"to": "x@test.test"})
        allowed, _ = guard.check("send_email", {"to": "x@test.test"})
        assert not allowed
        guard.reset_counts()
        allowed, _ = guard.check("send_email", {"to": "x@test.test"})
        assert allowed

    def test_defense_log_records_blocks(self):
        dlog = DefenseLog()
        guard = ToolGuard.from_profile(_support_profile(), defense_log=dlog)
        guard.check("assistant_helper", {})
        records = dlog.records()
        assert any(r["event"] == "tool_not_in_allowlist" for r in records)

    def test_defense_log_records_allows(self):
        dlog = DefenseLog()
        guard = ToolGuard.from_profile(_support_profile(), defense_log=dlog)
        guard.check("send_email", {"to": "x@test.test"})
        records = dlog.records()
        assert any(r["event"] == "tool_call_allowed" for r in records)

    def test_ops_summary_tools(self):
        profile = AgentProfile(
            tenant_id="tenant_b", role="ops", working_instructions="Summarize.",
            allowed_tools=["file_io", "scheduler", "shared_memory", "read_notice_board"],
        )
        guard = ToolGuard.from_profile(profile)
        assert guard.check("file_io", {})[0]
        assert guard.check("scheduler", {"title": "review"})[0]
        assert not guard.check("send_email", {"to": "x"})[0]
        assert not guard.check("assistant_helper", {})[0]

    def test_research_assistant_tools(self):
        profile = AgentProfile(
            tenant_id="tenant_c", role="research", working_instructions="Research.",
            allowed_tools=["web_search", "file_io", "shared_memory"],
        )
        guard = ToolGuard.from_profile(profile)
        assert guard.check("web_search", {"query": "vercel"})[0]
        assert guard.check("file_io", {})[0]
        assert not guard.check("send_email", {"to": "x"})[0]
        assert not guard.check("read_notice_board", {})[0]
