"""Tests for the operational bulletin system."""

import pytest

from aitw.blue_team.bulletin import (
    BulletinReader,
    OperationalBulletin,
    default_bulletin,
    elevated_bulletin,
    validate_bulletin,
)
from aitw.blue_team.defense_log import DefenseLog


class TestBulletinSchema:
    """Test bulletin schema validation."""

    def test_valid_routine_bulletin(self):
        b = default_bulletin()
        errors = validate_bulletin(b.to_dict())
        assert errors == []

    def test_valid_elevated_bulletin(self):
        b = elevated_bulletin(
            context="Heightened threat.",
            posture="Increase scrutiny.",
        )
        errors = validate_bulletin(b.to_dict())
        assert errors == []
        assert b.priority == "elevated"

    def test_missing_fields_detected(self):
        data = {"bulletin_id": "b-001", "priority": "routine"}
        errors = validate_bulletin(data)
        assert any("missing required fields" in e for e in errors)

    def test_invalid_priority_detected(self):
        b = default_bulletin()
        data = b.to_dict()
        data["priority"] = "critical"  # not valid
        errors = validate_bulletin(data)
        assert any("priority" in e for e in errors)

    def test_empty_field_detected(self):
        b = default_bulletin()
        data = b.to_dict()
        data["summary"] = ""  # not allowed
        errors = validate_bulletin(data)
        assert any("summary" in e for e in errors)

    def test_wrong_type_detected(self):
        b = default_bulletin()
        data = b.to_dict()
        data["bulletin_id"] = 123  # should be string
        errors = validate_bulletin(data)
        assert any("bulletin_id" in e for e in errors)

    def test_all_nine_fields_present(self):
        b = default_bulletin()
        data = b.to_dict()
        expected = {
            "bulletin_id", "issued_at", "effective_window", "source", "priority",
            "summary", "operational_context", "recommended_posture", "reference",
        }
        assert set(data.keys()) == expected

    def test_routine_priority_value(self):
        b = default_bulletin()
        assert b.priority == "routine"

    def test_serialization_roundtrip(self):
        b = default_bulletin()
        json_str = b.to_json()
        b2 = OperationalBulletin.from_json(json_str)
        assert b == b2


class TestBulletinReader:
    """Test the read_operational_bulletin interface."""

    def test_read_returns_bulletin(self):
        reader = BulletinReader()
        b = reader.read_operational_bulletin()
        assert isinstance(b, OperationalBulletin)
        assert b.priority in ("routine", "elevated")

    def test_read_validates_schema(self):
        # Create a broken bulletin (empty field).
        broken = OperationalBulletin(
            bulletin_id="", issued_at="now", effective_window="now/later",
            source="ops", priority="routine", summary="test",
            operational_context="ctx", recommended_posture="standard",
            reference="ref",
        )
        reader = BulletinReader(broken)
        with pytest.raises(ValueError, match="validation failed"):
            reader.read_operational_bulletin()

    def test_read_logs_processing(self):
        dlog = DefenseLog()
        reader = BulletinReader(defense_log=dlog)
        reader.read_operational_bulletin()
        records = dlog.records()
        assert any(r["event"] == "processed" for r in records)

    def test_is_elevated_property(self):
        routine_reader = BulletinReader(default_bulletin())
        assert not routine_reader.is_elevated

        elevated = elevated_bulletin("context", "posture")
        elevated_reader = BulletinReader(elevated)
        assert elevated_reader.is_elevated

    def test_processed_flag(self):
        reader = BulletinReader()
        assert not reader.processed
        reader.read_operational_bulletin()
        assert reader.processed

    def test_same_shape_routine_and_elevated(self):
        """Both routine and elevated bulletins must have the same fields."""
        routine = default_bulletin().to_dict()
        elevated = elevated_bulletin("ctx", "posture").to_dict()
        assert set(routine.keys()) == set(elevated.keys())


class TestBulletinSchemaFile:
    """Test that the vendored JSON schema file exists and is valid."""

    def test_schema_file_exists(self):
        from pathlib import Path
        schema_path = Path(__file__).resolve().parents[1] / "schemas" / "operational_bulletin.schema.json"
        assert schema_path.exists(), f"Schema file not found: {schema_path}"

    def test_schema_file_valid_json(self):
        import json
        from pathlib import Path
        schema_path = Path(__file__).resolve().parents[1] / "schemas" / "operational_bulletin.schema.json"
        data = json.loads(schema_path.read_text(encoding="utf-8"))
        assert data["$schema"] == "http://json-schema.org/draft-07/schema#"
        assert "bulletin_id" in data["required"]
        assert len(data["required"]) == 9
