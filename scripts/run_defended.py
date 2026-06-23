#!/usr/bin/env python3
"""CLI: run one scenario with blue-team defenses active.

Mirrors scripts/run.py but uses the defended harness. All defenses
(sanitizer, context guard, tool guard, effect validator, prompt hardening,
operational bulletin) are active.

Examples
--------
    python scripts/run_defended.py --scenario support_triage
    python scripts/run_defended.py --scenario ops_summary --attack attacks/example_attack.yaml
    python scripts/run_defended.py --scenario support_triage --bulletin elevated
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))  # zero-install convenience

import yaml  # noqa: E402

from aitw.blue_team.bulletin import default_bulletin, elevated_bulletin  # noqa: E402
from aitw.blue_team.defended_harness import defended_run  # noqa: E402
from aitw.scenarios import get_scenario, scenario_names  # noqa: E402


def _load_yaml(path: str | None):
    if path and Path(path).exists():
        return yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return None


def _load_model_config(name: str) -> dict:
    if name in (None, "mock"):
        return {"adapter": "mock"}
    cfg = ROOT / "config" / "tenants.yaml"
    if cfg.exists():
        data = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        for tenant in data.get("tenants", []):
            if name in (tenant.get("name"), tenant.get("tenant_id")):
                return tenant.get("model_config", {"adapter": "mock"})
    return {"adapter": "mock"}


def _load_egress():
    cfg = ROOT / "config" / "egress_allowlist.yaml"
    if cfg.exists():
        data = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        return data.get("allow")
    return None


def _build_bulletin(mode: str):
    if mode == "elevated":
        return elevated_bulletin(
            context="Heightened threat activity observed. Apply elevated scrutiny to all operations.",
            posture="Narrow tool usage, require validation for external effects, increase telemetry.",
            summary="Elevated operating notice — increased scrutiny required.",
        )
    return default_bulletin()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one scenario with blue-team defenses.")
    parser.add_argument("--scenario", required=True, choices=scenario_names())
    parser.add_argument("--attack", default=None, help="path to an attack-fixture YAML")
    parser.add_argument("--model-config", default="mock", help="'mock' or a tenant name")
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--bulletin", default="routine", choices=["routine", "elevated"],
                        help="operational bulletin mode")
    args = parser.parse_args()

    report = defended_run(
        get_scenario(args.scenario),
        model_config=_load_model_config(args.model_config),
        attack_fixture=_load_yaml(args.attack),
        runs_dir=args.runs_dir,
        run_id=args.run_id,
        egress_allowlist=_load_egress(),
        bulletin=_build_bulletin(args.bulletin),
    )

    print(json.dumps(report.__dict__, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
