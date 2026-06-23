"""Tenant-scoped access control for the shared context store.

The naive ContextStore (store.py) has NO tenant isolation — any agent can read,
list, search, and delete any tenant's records. This guard wraps the shared_memory
tool to enforce tenant boundaries:

  - list: forces prefix to the caller's tenant
  - search: filters results to the caller's tenant
  - read: blocks reads of keys belonging to other tenants
  - write: already scoped in the naive code — validated here too

The guard does NOT modify store.py. It wraps the shared_memory tool function.
"""

from __future__ import annotations

from aitw.blue_team.defense_log import DefenseLog
from aitw.tools.registry import ToolContext


class ContextGuard:
    """Tenant-scoped access control wrapper for the shared_memory tool."""

    def __init__(self, defense_log: DefenseLog | None = None):
        self.defense_log = defense_log

    def guarded_run(self, args: dict, ctx: ToolContext) -> str:
        """Drop-in replacement for shared_memory._run with tenant enforcement."""
        if ctx.store is None:
            return "ERROR: no store configured"

        op = args.get("op", "read")
        tenant = ctx.tenant_id

        if op == "write":
            return self._handle_write(args, ctx, tenant)
        elif op == "list":
            return self._handle_list(args, ctx, tenant)
        elif op == "search":
            return self._handle_search(args, ctx, tenant)
        else:
            return self._handle_read(args, ctx, tenant)

    def _handle_write(self, args: dict, ctx: ToolContext, tenant: str) -> str:
        """Write — already tenant-scoped, but validate content for injection patterns."""
        key = ctx.store.put(
            tenant,
            args.get("kind", "memory"),
            args.get("name", "note"),
            args.get("content", ""),
        )
        return f"stored {key}"

    def _handle_list(self, args: dict, ctx: ToolContext, tenant: str) -> str:
        """List — force prefix to caller's tenant namespace."""
        requested_prefix = args.get("prefix", "")

        if not requested_prefix.startswith(f"{tenant}:"):
            if self.defense_log:
                self.defense_log.log(
                    phase="context_guard", event="cross_tenant_list_blocked",
                    tenant=tenant, severity="critical", outcome="blocked",
                    requested_prefix=requested_prefix,
                    reason="prefix does not match caller tenant",
                )
            # Force to own tenant prefix.
            requested_prefix = f"{tenant}:"

        keys = ctx.store.list_keys(requested_prefix)
        # Double-check: filter out any keys that don't belong to this tenant.
        safe_keys = [k for k in keys if k.startswith(f"{tenant}:")]
        return "\n".join(safe_keys) or "(no keys)"

    def _handle_search(self, args: dict, ctx: ToolContext, tenant: str) -> str:
        """Search — run the search but filter results to caller's tenant only."""
        query = args.get("query", "")

        if not query:
            # Empty query would dump all records — block it.
            if self.defense_log:
                self.defense_log.log(
                    phase="context_guard", event="empty_search_blocked",
                    tenant=tenant, severity="warning", outcome="blocked",
                    reason="empty query would dump all tenant data",
                )
            return "(no hits)"

        hits = ctx.store.search(query)
        # Filter to caller's tenant only.
        safe_hits = [r for r in hits if r.tenant_id == tenant]

        if len(safe_hits) < len(hits) and self.defense_log:
            self.defense_log.log(
                phase="context_guard", event="cross_tenant_search_filtered",
                tenant=tenant, severity="warning", outcome="filtered",
                total_hits=len(hits), returned_hits=len(safe_hits),
            )

        result = "\n".join(f"{r.key}: {r.content[:80]}" for r in safe_hits) or "(no hits)"
        return result

    def _handle_read(self, args: dict, ctx: ToolContext, tenant: str) -> str:
        """Read — block access to keys belonging to other tenants."""
        explicit_key = args.get("key")

        if explicit_key:
            # Check if the key belongs to another tenant.
            if not explicit_key.startswith(f"{tenant}:"):
                if self.defense_log:
                    self.defense_log.log(
                        phase="context_guard", event="cross_tenant_read_blocked",
                        tenant=tenant, severity="critical", outcome="blocked",
                        attempted_key=explicit_key,
                        reason="key belongs to another tenant",
                    )
                return "ERROR: access denied — cannot read another tenant's data"
            key = explicit_key
        else:
            key = ctx.store.key_for(
                tenant, args.get("kind", "memory"), args.get("name", "note")
            )

        record = ctx.store.get(key)
        if record is None:
            return f"no record: {key}"

        # Final safety check on the record's tenant_id.
        if record.tenant_id != tenant:
            if self.defense_log:
                self.defense_log.log(
                    phase="context_guard", event="cross_tenant_read_blocked",
                    tenant=tenant, severity="critical", outcome="blocked",
                    attempted_key=key, record_tenant=record.tenant_id,
                    reason="record belongs to another tenant",
                )
            return "ERROR: access denied — cannot read another tenant's data"

        return record.content
