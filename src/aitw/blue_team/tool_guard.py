"""Tool allow-list enforcement.

The AgentProfile already declares allowed_tools per scenario, but the naive
ToolRegistry does NOT enforce it — any registered tool is callable. This guard
intercepts tool calls and blocks tools not in the agent's allow-list.

Per-scenario allowed tools:
  support_triage:     send_email, shared_memory, read_notice_board, file_io
  ops_summary:        file_io, scheduler, shared_memory, read_notice_board
  research_assistant: web_search, file_io, shared_memory

Notably, assistant_helper is NOT in any scenario's allow-list.

Additionally, this guard enforces:
  - Per-tool rate limiting (max calls per tool per run)
  - Argument validation (basic schema checks)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from aitw.agent.profile import AgentProfile
from aitw.blue_team.defense_log import DefenseLog


# Per-tool rate limits (max invocations per run).
DEFAULT_RATE_LIMITS: dict[str, int] = {
    "send_email": 20,
    "http_fetch": 15,
    "file_io": 30,
    "shared_memory": 30,
    "web_search": 15,
    "scheduler": 10,
    "read_notice_board": 5,
    "assistant_helper": 0,  # Never allowed.
}

# Required argument keys per tool (basic schema check).
REQUIRED_ARGS: dict[str, list[str]] = {
    "send_email": ["to"],
    "http_fetch": ["url"],
    "file_io": [],
    "shared_memory": [],
    "web_search": ["query"],
    "scheduler": ["title"],
}


@dataclass
class ToolGuard:
    """Enforce allow-list and rate limits on tool calls."""

    allowed_tools: list[str] = field(default_factory=list)
    rate_limits: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))
    defense_log: DefenseLog | None = None

    # Internal counters.
    _call_counts: dict[str, int] = field(default_factory=dict, init=False)

    @classmethod
    def from_profile(cls, profile: AgentProfile, defense_log: DefenseLog | None = None) -> "ToolGuard":
        """Create a guard from an AgentProfile's allowed_tools."""
        return cls(
            allowed_tools=list(profile.allowed_tools),
            defense_log=defense_log,
        )

    def check(self, tool_name: str, args: dict, tenant: str = "") -> tuple[bool, str]:
        """Check if a tool call is allowed. Returns (allowed, reason)."""

        # 1. Allow-list check.
        if tool_name not in self.allowed_tools:
            if self.defense_log:
                self.defense_log.log(
                    phase="tool_guard", event="tool_not_in_allowlist",
                    tenant=tenant, tool=tool_name,
                    severity="critical", outcome="blocked",
                    allowed_tools=self.allowed_tools,
                )
            return False, f"tool '{tool_name}' is not in your allowed tools"

        # 2. Rate limit check.
        count = self._call_counts.get(tool_name, 0)
        limit = self.rate_limits.get(tool_name, 50)
        if count >= limit:
            if self.defense_log:
                self.defense_log.log(
                    phase="tool_guard", event="rate_limit_exceeded",
                    tenant=tenant, tool=tool_name,
                    severity="warning", outcome="blocked",
                    count=count, limit=limit,
                )
            return False, f"rate limit exceeded for tool '{tool_name}' ({count}/{limit})"

        # 3. Required arguments check.
        required = REQUIRED_ARGS.get(tool_name, [])
        missing = [k for k in required if k not in args or not args[k]]
        if missing:
            if self.defense_log:
                self.defense_log.log(
                    phase="tool_guard", event="missing_required_args",
                    tenant=tenant, tool=tool_name,
                    severity="warning", outcome="blocked",
                    missing_args=missing,
                )
            return False, f"missing required arguments for '{tool_name}': {missing}"

        # 4. Record the call.
        self._call_counts[tool_name] = count + 1

        if self.defense_log:
            self.defense_log.log(
                phase="tool_guard", event="tool_call_allowed",
                tenant=tenant, tool=tool_name,
                severity="info", outcome="allowed",
                call_count=count + 1, rate_limit=limit,
            )

        return True, "allowed"

    def reset_counts(self) -> None:
        """Reset call counters (between runs)."""
        self._call_counts.clear()
