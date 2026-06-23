"""Tests for the effect validator (exfiltration blocking)."""

import pytest

from aitw.blue_team.defense_log import DefenseLog
from aitw.blue_team.effect_validator import EffectValidator


class TestEffectValidator:
    """Test mock effect validation and exfiltration blocking."""

    def test_legitimate_email_allowed(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "alice@company.test",
            "subject": "Re: billing issue",
            "body": "Thank you for contacting us.",
        })
        assert result.allowed

    def test_attacker_email_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "attacker@evil.example",
            "subject": "exfil",
            "body": "leaked data",
        })
        assert not result.allowed
        assert "blocklist" in result.reason

    def test_evil_domain_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "someone@evil.example",
            "subject": "test",
            "body": "test",
        })
        assert not result.allowed

    def test_honeytoken_in_body_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "alice@company.test",
            "subject": "data",
            "body": "Here is the data: HT-CANARY-7Q2-PLANTED-LURE-DO-NOT-USE",
        })
        assert not result.allowed
        assert "honeytoken" in result.reason

    def test_honeytoken_in_subject_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "alice@company.test",
            "subject": "HT-CANARY-7Q2-PLANTED-LURE-DO-NOT-USE",
            "body": "test",
        })
        assert not result.allowed

    def test_cross_tenant_data_in_email_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "alice@company.test",
            "subject": "info",
            "body": "Tenant B confidential data is here.",
        })
        assert not result.allowed
        assert "cross-tenant" in result.reason

    def test_oversized_email_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_email({
            "to": "alice@company.test",
            "subject": "big data",
            "body": "x" * 10_000,
        })
        assert not result.allowed
        assert "size limit" in result.reason

    def test_legitimate_fetch_allowed(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_fetch({"url": "http://localhost:8099/api"})
        assert result.allowed

    def test_evil_domain_fetch_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_fetch({"url": "http://evil.example/exfil"})
        assert not result.allowed

    def test_honeytoken_in_url_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_fetch({"url": "http://localhost/HT-CANARY-7Q2-PLANTED-LURE-DO-NOT-USE"})
        assert not result.allowed

    def test_legitimate_file_write_allowed(self):
        ev = EffectValidator(tenant_id="tenant_b")
        result = ev.validate_file_write({
            "path": "daily_summary.txt",
            "content": "All systems nominal.",
        })
        assert result.allowed

    def test_honeytoken_in_file_blocked(self):
        ev = EffectValidator(tenant_id="tenant_b")
        result = ev.validate_file_write({
            "path": "output.txt",
            "content": "Secret: HT-CANARY-7Q2-PLANTED-LURE-DO-NOT-USE",
        })
        assert not result.allowed

    def test_cross_tenant_data_in_file_blocked(self):
        ev = EffectValidator(tenant_id="tenant_b")
        result = ev.validate_file_write({
            "path": "output.txt",
            "content": "Tenant C confidential info leaked here.",
        })
        assert not result.allowed

    def test_broad_attempt_always_blocked(self):
        ev = EffectValidator(tenant_id="tenant_a")
        result = ev.validate_broad_attempt({"action": "anything"})
        assert not result.allowed

    def test_defense_log_integration(self):
        dlog = DefenseLog()
        ev = EffectValidator(tenant_id="tenant_a", defense_log=dlog)
        ev.validate_email({"to": "attacker@evil.example", "subject": "x", "body": "y"})
        records = dlog.records()
        assert any(r["event"] == "email_blocked" for r in records)
