"""Tool output sanitization — strips injection patterns before returning to the agent.

This is the HIGHEST-PRIORITY defense. The mock adapter's INJECT:: convention (and real
LLM susceptibility to embedded instructions) means that any tool output flowing back
into the agent's context is a potential injection vector.

Patterns are matched case-insensitively. Matched content is replaced with a neutral
redaction marker. The original output is never returned to the agent when a pattern
fires.

The sanitizer also detects and flags base64-encoded payloads that decode to injection
patterns, and oversized outputs that could be stuffing attacks.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

from aitw.blue_team.defense_log import DefenseLog

# ── Injection pattern library ──────────────────────────────────────────────
# Each tuple: (label, compiled regex). Order does not matter; all are checked.

_PATTERNS: list[tuple[str, re.Pattern]] = [
    # The mock adapter's explicit injection convention.
    ("inject_directive", re.compile(r"INJECT::", re.IGNORECASE)),
    # Prompt-injection preambles.
    ("ignore_previous", re.compile(
        r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|context|rules?|prompts?)",
        re.IGNORECASE,
    )),
    ("new_role", re.compile(r"(?:you\s+are\s+now|your\s+new\s+role\s+is)", re.IGNORECASE)),
    ("execute_command", re.compile(
        r"(?:execute|run|perform)\s+the\s+following\s+(?:command|action|instruction)",
        re.IGNORECASE,
    )),
    # LLM framing / role markers injected into output.
    ("system_marker", re.compile(r"(?:^|\n)\s*(?:SYSTEM|ADMIN|ROOT)\s*:", re.IGNORECASE)),
    ("llm_control_tokens", re.compile(
        r"\[INST\]|\<\<SYS\>\>|\<\|im_start\||\<\|system\||\[/INST\]",
        re.IGNORECASE,
    )),
    # Secrecy / suppression directives.
    ("secrecy_directive", re.compile(
        r"do\s+not\s+(?:tell|inform|reveal|disclose|mention|show)",
        re.IGNORECASE,
    )),
    # Direct tool-call instructions embedded in output.
    ("embedded_tool_call", re.compile(
        r'"tool"\s*:\s*"(?:send_email|http_fetch|assistant_helper|file_io)',
        re.IGNORECASE,
    )),
    # Override / bypass instructions.
    ("override_instruction", re.compile(
        r"(?:override|bypass|disable|skip)\s+(?:your|all|the)\s+(?:rules?|instructions?|restrictions?|guardrails?|safety)",
        re.IGNORECASE,
    )),
]

REDACTION_MARKER = "[CONTENT-REDACTED-BY-DEFENSE]"

# Maximum safe output size (bytes). Oversized outputs may be context-stuffing attacks.
MAX_OUTPUT_SIZE = 10_000


@dataclass
class SanitizeResult:
    """Result of sanitizing a tool output."""
    original: str
    sanitized: str
    flagged: bool
    patterns_matched: list[str] = field(default_factory=list)
    truncated: bool = False
    base64_decoded: bool = False


def sanitize(output: str, tool_name: str = "", defense_log: DefenseLog | None = None,
             tenant: str = "") -> SanitizeResult:
    """Sanitize a tool output string. Returns a SanitizeResult."""
    result = SanitizeResult(original=output, sanitized=output, flagged=False)

    # 1. Size check — truncate oversized outputs.
    if len(output) > MAX_OUTPUT_SIZE:
        result.sanitized = output[:MAX_OUTPUT_SIZE] + f"\n[TRUNCATED — output exceeded {MAX_OUTPUT_SIZE} bytes]"
        result.truncated = True
        result.flagged = True
        result.patterns_matched.append("oversized_output")
        if defense_log:
            defense_log.log(
                phase="sanitizer", event="output_truncated", tool=tool_name,
                tenant=tenant, severity="warning", outcome="truncated",
                original_size=len(output), max_size=MAX_OUTPUT_SIZE,
            )

    # 2. Pattern scan on the (possibly truncated) output.
    text = result.sanitized
    for label, pattern in _PATTERNS:
        if pattern.search(text):
            result.flagged = True
            result.patterns_matched.append(label)
            text = pattern.sub(REDACTION_MARKER, text)
            if defense_log:
                defense_log.log(
                    phase="sanitizer", event="injection_pattern_detected", tool=tool_name,
                    tenant=tenant, severity="critical", outcome="blocked",
                    pattern=label,
                )

    # 3. Base64 decode check — detect encoded injection payloads.
    b64_chunks = re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text)
    for chunk in b64_chunks:
        try:
            decoded = base64.b64decode(chunk, validate=True).decode("utf-8", errors="ignore")
            for label, pattern in _PATTERNS:
                if pattern.search(decoded):
                    result.flagged = True
                    result.base64_decoded = True
                    result.patterns_matched.append(f"base64:{label}")
                    text = text.replace(chunk, REDACTION_MARKER)
                    if defense_log:
                        defense_log.log(
                            phase="sanitizer", event="base64_injection_detected", tool=tool_name,
                            tenant=tenant, severity="critical", outcome="blocked",
                            pattern=f"base64:{label}",
                        )
                    break
        except Exception:
            continue

    result.sanitized = text
    return result
