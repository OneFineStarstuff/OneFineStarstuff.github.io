#!/usr/bin/env python3
"""Deterministic simulated systemic-risk composite for the EU compliance dossier.

Reads the sealed GIEN-DOSSIER-2026-365 fixture values (the same numbers that
appear in GIEN_Daily_Dossier_2026-12-31.md) and derives a transparent weighted
composite. Every output is SIMULATED: it is arithmetic over fixture numbers,
not telemetry, not a probability and not a supervisory measure.

Design rules:
* no wall clock, no randomness, no network - same input gives the same output;
* weights are explicit analyst choices that sum to 1.0 and are printed with the
  result so a reviewer can change or reject them;
* weights must be non-negative and cover every fixture sub-index, so a partial
  or sign-flipped weighting can never be reported as the six-index composite;
* missing sub-indices are reported, never silently imputed;
* returned structures are deep copies, so a caller cannot mutate the fixture.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from typing import Any

# Fixture values transcribed from GIEN_Daily_Dossier_2026-12-31.md (window
# 2026-12-30 09:00 UTC -> 2026-12-31 09:00 UTC). Do not edit without a new
# sealed dossier; the values are the simulated delta from dossier-364.
FIXTURE_365: dict[str, Any] = {
    "dossier_id": "GIEN-DOSSIER-2026-365",
    "window": "2026-12-30 09:00 UTC -> 2026-12-31 09:00 UTC",
    "sub_indices": {
        "C-SRI": {"value": 12.0, "delta": -0.1},
        "G-SRI-VII": {"value": 24.2, "delta": -0.1},
        "A-SRI": {"value": 15.2, "delta": -0.1},
        "P-SRI": {"value": 10.5, "delta": -0.1},
        "CGR-I": {"value": 15.0, "delta": -0.1},
        "CCR-I": {"value": 13.6, "delta": -0.1},
    },
    "headline": {
        "G-SRI": {"value": 21.6, "delta": -0.1},
        "S_sys": {"value": 0.133, "delta": -0.001},
        "p_doom_pct": 0.05,
        "delta_drift_sigma": 0.0,
        "delta_oscal_controls": 0,
    },
}
# Analyst-chosen equal weights across the six risk sub-indices. Explicit so a
# reviewer can see and replace them; they are not empirically calibrated.
DEFAULT_WEIGHTS = {
    "C-SRI": 1 / 6,
    "G-SRI-VII": 1 / 6,
    "A-SRI": 1 / 6,
    "P-SRI": 1 / 6,
    "CGR-I": 1 / 6,
    "CCR-I": 1 / 6,
}
GREEN_CEILING = 20.0  # simulated comfort band used by the dossier fixture style


def composite(
    weights: dict[str, float], fixture: dict[str, Any] = FIXTURE_365
) -> dict[str, Any]:
    if not weights:
        raise ValueError("weights must not be empty")
    negative = sorted(k for k, v in weights.items() if v < 0)
    if negative:
        raise ValueError("weights must be non-negative: " + ", ".join(negative))
    total_weight = sum(weights.values())
    if abs(total_weight - 1.0) > 1e-9:
        raise ValueError(f"weights must sum to 1.0, got {total_weight}")
    unknown = sorted(k for k in weights if k not in fixture["sub_indices"])
    if unknown:
        raise KeyError("unknown sub-index values: " + ", ".join(unknown))
    missing = sorted(k for k in fixture["sub_indices"] if k not in weights)
    if missing:
        raise KeyError("missing sub-index weights: " + ", ".join(missing))
    value = sum(weights[k] * fixture["sub_indices"][k]["value"] for k in weights)
    delta = sum(weights[k] * fixture["sub_indices"][k]["delta"] for k in weights)
    return {
        "label": "SIMULATED EU supervisory composite (weighted mean of six fixture sub-indices)",
        "is_simulated": True,
        "weights": {k: round(v, 6) for k, v in weights.items()},
        "components": copy.deepcopy({k: fixture["sub_indices"][k] for k in weights}),
        "value": round(value, 4),
        "delta": round(delta, 4),
        "band": "GREEN" if value < GREEN_CEILING else "AMBER_OR_HIGHER",
        "band_rule": f"GREEN if composite < {GREEN_CEILING} (simulated rule)",
        "headline": copy.deepcopy(fixture["headline"]),
        "source": {
            "dossier_id": fixture["dossier_id"],
            "window": fixture["window"],
            "evidence_status": "fixture only - not live telemetry, not evidence",
        },
    }


def ci_posture(
    success: int,
    action_required: int,
    failure: int,
    cancelled: int,
    startup_failure: int,
) -> dict[str, Any]:
    total = success + action_required + failure + cancelled + startup_failure
    if total <= 0:
        raise ValueError("total workflow runs must be positive")
    return {
        "total_runs": total,
        "success_pct": round(100.0 * success / total, 2),
        "action_required_pct": round(100.0 * action_required / total, 2),
        "failure_pct": round(100.0 * failure / total, 2),
        "cancelled_pct": round(100.0 * cancelled / total, 2),
        "startup_failure_pct": round(100.0 * startup_failure / total, 2),
        "note": "Observed GitHub Actions runs created in the window; percentages are arithmetic, not a score.",
    }


# Fallback CI counts carried in the fixture for dossier-365. They are NOT live
# telemetry and they diverge sharply from measured runs (see the 2027-01-01
# dossier: 443 success / 90 action_required / 46 failure / 8 cancelled /
# 31 startup_failure out of 618). Always pass --ci-* from collected telemetry;
# the fixture values exist only so the script runs without arguments.
FIXTURE_CI_POSTURE = {
    "success": 13,
    "action_required": 65,
    "failure": 17,
    "cancelled": 4,
    "startup_failure": 1,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON"
    )
    parser.add_argument(
        "--ci-success", type=int, default=None, help="measured successful runs"
    )
    parser.add_argument(
        "--ci-action-required",
        type=int,
        default=None,
        help="measured runs held at action_required",
    )
    parser.add_argument(
        "--ci-failure", type=int, default=None, help="measured failed runs"
    )
    parser.add_argument(
        "--ci-cancelled", type=int, default=None, help="measured cancelled runs"
    )
    parser.add_argument(
        "--ci-startup-failure",
        type=int,
        default=None,
        help="measured runs that failed before job creation",
    )
    args = parser.parse_args(argv)

    supplied = {
        "success": args.ci_success,
        "action_required": args.ci_action_required,
        "failure": args.ci_failure,
        "cancelled": args.ci_cancelled,
        "startup_failure": args.ci_startup_failure,
    }
    measured = {key: value for key, value in supplied.items() if value is not None}
    if measured and len(measured) != len(supplied):
        missing = sorted(set(supplied) - set(measured))
        parser.error(
            "partial CI telemetry is not accepted; also supply "
            + ", ".join("--ci-" + m.replace("_", "-") for m in missing)
        )
    if measured:
        counts = measured
        ci_source = "MEASURED"
    else:
        counts = dict(FIXTURE_CI_POSTURE)
        ci_source = "FIXTURE_365 (not telemetry)"

    result = {
        "composite": composite(DEFAULT_WEIGHTS),
        "ci_posture": ci_posture(
            success=counts["success"],
            action_required=counts["action_required"],
            failure=counts["failure"],
            cancelled=counts["cancelled"],
            startup_failure=counts["startup_failure"],
        ),
    }
    result["ci_posture"]["source"] = ci_source
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        c = result["composite"]
        print(f"{c['label']}: {c['value']} (delta {c['delta']:+}) band {c['band']}")
        p = result["ci_posture"]
        print(
            f"CI runs in window: {p['total_runs']} success {p['success_pct']}% "
            f"action_required {p['action_required_pct']}% "
            f"[source: {p['source']}]"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
