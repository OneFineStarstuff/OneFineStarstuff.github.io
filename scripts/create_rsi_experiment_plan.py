#!/usr/bin/env python3
"""Create a deterministic GIEN RSI plan manifest; do not execute experiments."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rsi_experiment_plan import PlanValidationError, build_matched_budget_plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a matched-budget RSI study pre-registration and emit a "
            "plan-only manifest. This command never launches agents or code."
        )
    )
    parser.add_argument(
        "--input", type=Path, required=True, help="Study configuration JSON"
    )
    parser.add_argument(
        "--output", type=Path, help="Output JSON path; defaults to stdout"
    )
    args = parser.parse_args(argv)

    try:
        study = json.loads(args.input.read_text(encoding="utf-8"))
        plan = build_matched_budget_plan(study)
    except (OSError, json.JSONDecodeError, PlanValidationError) as exc:
        print(f"[FAIL] Unable to create RSI plan: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"[FAIL] Unable to write plan: {exc}", file=sys.stderr)
            return 1
        print(f"[PASS] Plan-only manifest written to {args.output}")
        print("[INFO] No agents or candidate code were executed.")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
