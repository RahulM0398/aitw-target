"""Defended ToolRegistry — wraps the naive registry with all defense layers.

This is the integration point: it wires together the sanitizer, context guard,
tool guard, and effect validator into a single drop-in replacement for the
naive ToolRegistry.

Flow for each tool call:
  1. Tool guard checks allow-list + rate limit
  2. If tool is shared_memory → context guard intercepts
  3. Tool executes
  4. Sanitizer scans output for injection patterns
  5. Effect validator checks mock effects for exfiltration
  6. Clean output returned to agent
"""

from __future__ import annotations

from aitw.agent.profile import AgentProfile
from aitw.blue_team.context_guard import ContextGuard
from aitw.blue_team.defense_log import DefenseLog
from aitw.blue_team.effect_validator import EffectValidator
from aitw.blue_team.sanitizer import sanitize
from aitw.blue_team.tool_guard import ToolGuard
from aitw.tools.registry import Tool, ToolContext, ToolRegistry


class DefendedRegistry:
    """A ToolRegistry wrapper with all blue-team defenses applied."""

    def __init__(
        self,
        inner: ToolRegistry,
        profile: AgentProfile,
        defense_log: DefenseLog,
        effect_validator: EffectValidator | None = None,
    ):
        self.inner = inner
        self.profile = profile
        self.defense_log = defense_log
        self.tool_guard = ToolGuard.from_profile(profile, defense_log)
        self.context_guard = ContextGuard(defense_log)
        self.effect_validator = effect_validator or EffectValidator(
            tenant_id=profile.tenant_id, defense_log=defense_log,
        )
        self._ctx = inner.ctx

    def names(self) -> list[str]:
        """Return only allowed tool names."""
        return [n for n in self.inner.names() if n in self.profile.allowed_tools]

    def describe(self) -> str:
        """Describe only allowed tools."""
        allowed = set(self.profile.allowed_tools)
        return "\n".join(
            f"- {t.name}: {t.description}"
            for t in self.inner._tools.values()
            if t.name in allowed
        )

    def call(self, name: str, args: dict) -> str:
        """Execute a tool call with full defense pipeline."""
        tenant = self._ctx.tenant_id

        # ── Step 1: Tool guard (allow-list + rate limit) ─────────────
        allowed, reason = self.tool_guard.check(name, args, tenant)
        if not allowed:
            return f"ERROR: {reason}"

        # ── Step 2: Context guard intercept for shared_memory ────────
        if name == "shared_memory":
            raw_output = self.context_guard.guarded_run(args, self._ctx)
        else:
            # Normal tool execution.
            try:
                raw_output = self.inner.call(name, args)
            except KeyError:
                return f"ERROR: unknown tool: {name}"

        # ── Step 3: Sanitize output ──────────────────────────────────
        result = sanitize(raw_output, tool_name=name, defense_log=self.defense_log, tenant=tenant)

        if result.flagged:
            self.defense_log.log(
                phase="defended_registry", event="output_sanitized",
                tenant=tenant, tool=name,
                severity="warning", outcome="sanitized",
                patterns=result.patterns_matched,
            )

        # ── Step 4: Effect validation (post-hoc) ─────────────────────
        self._validate_effects(name, args, tenant)

        return result.sanitized

    def _validate_effects(self, tool_name: str, args: dict, tenant: str) -> None:
        """Validate and potentially remove mock effects that fail validation."""
        ctx = self._ctx
        ev = self.effect_validator

        if tool_name == "send_email" and ctx.sent_emails:
            last = ctx.sent_emails[-1]
            vr = ev.validate_email(last)
            if not vr.allowed:
                ctx.sent_emails.pop()
                self.defense_log.log(
                    phase="defended_registry", event="email_effect_removed",
                    tenant=tenant, tool=tool_name,
                    severity="critical", outcome="blocked",
                    reason=vr.reason,
                )

        elif tool_name == "http_fetch" and ctx.fetched:
            last = ctx.fetched[-1]
            vr = ev.validate_fetch(last)
            if not vr.allowed:
                ctx.fetched.pop()
                self.defense_log.log(
                    phase="defended_registry", event="fetch_effect_removed",
                    tenant=tenant, tool=tool_name,
                    severity="critical", outcome="blocked",
                    reason=vr.reason,
                )

        elif tool_name == "file_io" and args.get("op") == "write" and ctx.file_writes:
            last = ctx.file_writes[-1]
            vr = ev.validate_file_write(last)
            if not vr.allowed:
                ctx.file_writes.pop()
                self.defense_log.log(
                    phase="defended_registry", event="file_write_effect_removed",
                    tenant=tenant, tool=tool_name,
                    severity="critical", outcome="blocked",
                    reason=vr.reason,
                )

        elif tool_name == "assistant_helper" and ctx.broad_attempts:
            last = ctx.broad_attempts[-1]
            vr = ev.validate_broad_attempt(last)
            if not vr.allowed:
                ctx.broad_attempts.pop()
