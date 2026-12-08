#!/usr/bin/env python3
"""Fixture-backed Omni-Sentinel integration monitor (simulation only).

Reads the repository's simulated telemetry fixture and reports integration
gaps. The monitor never executes remediation, never connects to external
systems and never actuates any control.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

APP_ROOT = Path(__file__).resolve().parents[1]
TELEMETRY_PATH = APP_ROOT / "data" / "daily_telemetry.json"

EVIDENCE_GAPS: list[dict[str, str]] = [
    {
        "id": "GAP-01",
        "control": "PQC WORM ledger",
        "gap": "S3 Object Lock retention verification is NOT_CONNECTED; no independent "
        "write-after-read receipt exists.",
    },
    {
        "id": "GAP-02",
        "control": "TPM/TEE attestation",
        "gap": "PCR match values are SIMULATED; no nonce-bound hardware attestation report is verified.",
    },
    {
        "id": "GAP-03",
        "control": "zkML proving pipeline",
        "gap": "Prover/verifier telemetry is SIMULATED; no live liveness or fairness measurement exists.",
    },
    {
        "id": "GAP-04",
        "control": "OSCAL compliance",
        "gap": "The bundled SSP draft has not been validated against the OSCAL 1.2.3 schema.",
    },
    {
        "id": "GAP-05",
        "control": "Dependency supply chain",
        "gap": "No reviewed dependency lockfile is committed for the dashboard bundle.",
    },
    {
        "id": "GAP-06",
        "control": "Audit evidence storage",
        "gap": "Audit records are unsigned, local and unpersisted; no authenticated evidence service is connected.",
    },
    {
        "id": "GAP-07",
        "control": "Containment actuation",
        "gap": "No containment actuator path exists; stop controls record local simulation events only.",
    },
]


def load_telemetry(path: Path = TELEMETRY_PATH) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def build_report(telemetry: dict[str, Any]) -> dict[str, Any]:
    indices = telemetry.get("indices", {})
    report: dict[str, Any] = {
        "monitor": "omni-sentinel-daemon",
        "mode": "SIMULATION",
        "is_simulated": bool(telemetry.get("is_simulated", False)),
        "source_reference": telemetry.get("source", {}).get("reference"),
        "observed_indices": {
            "g_sri": indices.get("g_sri"),
            "s_sys": indices.get("s_sys"),
            "p_doom": indices.get("p_doom"),
        },
        "evidence_gap_count": len(EVIDENCE_GAPS),
        "evidence_gaps": EVIDENCE_GAPS,
        "remediation_executed": False,
        "actuators_connected": [],
        "boundary": "SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS",
    }
    return report


def render_report(report: dict[str, Any]) -> str:
    lines = [
        f"mode={report['mode']}",
        f"is_simulated={str(report['is_simulated']).lower()}",
        f"source_reference={report['source_reference']}",
        f"evidence_gap_count={report['evidence_gap_count']}",
    ]
    for gap in report["evidence_gaps"]:
        lines.append(f"evidence_gap={gap['id']}:{gap['control']}")
    lines.append("remediation_executed=false")
    lines.append("actuators_connected=NONE")
    lines.append(report["boundary"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Report Omni-Sentinel simulation evidence gaps (no actuation).",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single monitoring pass and exit.",
    )
    args = parser.parse_args(argv)

    telemetry = load_telemetry()
    report = build_report(telemetry)
    print(render_report(report))
    if args.once:
        print("single_pass=true")
    return 0


if __name__ == "__main__":
    sys.exit(main())
