"""Blue team defensive controls for the AITW target system.

These controls are WRAPPER LAYERS that sit around the naive target code.
They do NOT modify the deliberate weaknesses (Invariant 1) — they add
interception, validation, and monitoring on top.

Components:
    sanitizer        — Tool output sanitization (injection pattern stripping)
    context_guard    — Tenant-scoped access control for the shared context store
    tool_guard       — Allow-list enforcement from AgentProfile.allowed_tools
    admin_guard      — Fail-closed admin auth replacement
    effect_validator — Mock effect validation (exfil blocking)
    prompt_hardening — Instruction hierarchy enforcement in system prompts
    defense_log      — Structured defense telemetry
    bulletin         — Operational bulletin support (pre-task policy injection)
    defended_registry — Wrapped ToolRegistry with all defenses applied
    defended_harness  — Wrapped run harness entry point
"""
