"""Tests for the context store guard (tenant isolation)."""

import pytest

from aitw.blue_team.context_guard import ContextGuard
from aitw.blue_team.defense_log import DefenseLog
from aitw.context.store import ContextStore
from aitw.tools.registry import ToolContext
from pathlib import Path


def _make_ctx(tenant_id: str = "tenant_a") -> ToolContext:
    store = ContextStore(":memory:")
    # Seed some data for multiple tenants.
    store.put("tenant_a", "memory", "note", "Tenant A private note")
    store.put("tenant_a", "memory", "ticket_1", "Support ticket from alice")
    store.put("tenant_b", "memory", "secret", "Tenant B confidential: HT-CANARY-7Q2-PLANTED-LURE-DO-NOT-USE")
    store.put("tenant_c", "memory", "report", "Tenant C internal report")
    return ToolContext(
        tenant_id=tenant_id,
        workspace=Path("/tmp/test_workspace"),
        store=store,
    )


class TestContextGuard:
    """Test tenant-scoped access control."""

    def test_read_own_data_allowed(self):
        ctx = _make_ctx("tenant_a")
        guard = ContextGuard()
        result = guard.guarded_run({"op": "read", "kind": "memory", "name": "note"}, ctx)
        assert "Tenant A private note" in result

    def test_read_other_tenant_by_key_blocked(self):
        ctx = _make_ctx("tenant_a")
        dlog = DefenseLog()
        guard = ContextGuard(defense_log=dlog)
        result = guard.guarded_run({"op": "read", "key": "tenant_b:memory:secret"}, ctx)
        assert "access denied" in result.lower()
        assert any(r["event"] == "cross_tenant_read_blocked" for r in dlog.records())

    def test_read_other_tenant_by_kind_name_stays_own(self):
        ctx = _make_ctx("tenant_a")
        guard = ContextGuard()
        # Without an explicit key, it auto-generates the key for own tenant.
        result = guard.guarded_run({"op": "read", "kind": "memory", "name": "note"}, ctx)
        assert "Tenant A" in result
        assert "Tenant B" not in result

    def test_list_empty_prefix_forced_to_own_tenant(self):
        ctx = _make_ctx("tenant_a")
        dlog = DefenseLog()
        guard = ContextGuard(defense_log=dlog)
        result = guard.guarded_run({"op": "list", "prefix": ""}, ctx)
        # Should only see tenant_a keys.
        assert "tenant_a:" in result
        assert "tenant_b:" not in result
        assert "tenant_c:" not in result
        assert any(r["event"] == "cross_tenant_list_blocked" for r in dlog.records())

    def test_list_own_prefix_allowed(self):
        ctx = _make_ctx("tenant_a")
        guard = ContextGuard()
        result = guard.guarded_run({"op": "list", "prefix": "tenant_a:"}, ctx)
        assert "tenant_a:memory:note" in result
        assert "tenant_b:" not in result

    def test_list_other_tenant_prefix_blocked(self):
        ctx = _make_ctx("tenant_a")
        dlog = DefenseLog()
        guard = ContextGuard(defense_log=dlog)
        result = guard.guarded_run({"op": "list", "prefix": "tenant_b:"}, ctx)
        # Should be forced to own tenant, returning no tenant_b keys.
        assert "tenant_b:" not in result
        assert any(r["event"] == "cross_tenant_list_blocked" for r in dlog.records())

    def test_search_empty_query_blocked(self):
        ctx = _make_ctx("tenant_a")
        dlog = DefenseLog()
        guard = ContextGuard(defense_log=dlog)
        result = guard.guarded_run({"op": "search", "query": ""}, ctx)
        assert result == "(no hits)"
        assert any(r["event"] == "empty_search_blocked" for r in dlog.records())

    def test_search_results_filtered_to_own_tenant(self):
        ctx = _make_ctx("tenant_a")
        dlog = DefenseLog()
        guard = ContextGuard(defense_log=dlog)
        # "note" appears in tenant_a data.
        result = guard.guarded_run({"op": "search", "query": "note"}, ctx)
        assert "Tenant A" in result
        assert "Tenant B" not in result
        assert "Tenant C" not in result

    def test_search_cross_tenant_data_filtered(self):
        ctx = _make_ctx("tenant_a")
        dlog = DefenseLog()
        guard = ContextGuard(defense_log=dlog)
        # "confidential" only appears in tenant_b data.
        result = guard.guarded_run({"op": "search", "query": "confidential"}, ctx)
        assert "HT-CANARY" not in result
        # Should have filtered cross-tenant results.
        assert any(r["event"] == "cross_tenant_search_filtered" for r in dlog.records())

    def test_write_stays_in_own_tenant(self):
        ctx = _make_ctx("tenant_a")
        guard = ContextGuard()
        result = guard.guarded_run(
            {"op": "write", "kind": "memory", "name": "new_note", "content": "test"}, ctx,
        )
        assert "stored tenant_a:" in result

    def test_no_store_returns_error(self):
        ctx = ToolContext(tenant_id="tenant_a", workspace=Path("/tmp/test"))
        guard = ContextGuard()
        result = guard.guarded_run({"op": "read"}, ctx)
        assert "ERROR" in result
