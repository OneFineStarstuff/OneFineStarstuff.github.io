#!/usr/bin/env python3
"""Assert that a GitHub repository ruleset meets the trust-backbone constraints.

Exit 0 only if all hold:
  1. enforcement is "active"
  2. required_status_checks is non-empty and strict policy is true
  3. pull_request.required_approving_review_count >= --min-approvals (default 1)
  4. bypass_actors is empty
  5. branch deletion and non-fast-forward pushes are forbidden
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def rule(rules: list, rtype: str) -> dict | None:
    for r in rules:
        if r.get("type") == rtype:
            return r
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--min-approvals", type=int, default=1)
    args = ap.parse_args()
    doc = json.loads(Path(args.path).read_text(encoding="utf-8"))
    rules = doc.get("rules", [])
    failures = []

    if doc.get("enforcement") != "active":
        failures.append("enforcement is not 'active'")

    rsc = rule(rules, "required_status_checks")
    if rsc is None:
        failures.append("required_status_checks rule missing")
    else:
        params = rsc.get("parameters", {})
        contexts = params.get("required_status_checks", [])
        if not contexts:
            failures.append(
                "required_status_checks is empty: no gate can block a merge"
            )
        if params.get("strict_required_status_checks_policy") is not True:
            failures.append("strict_required_status_checks_policy is not true")

    pr = rule(rules, "pull_request")
    if pr is None:
        failures.append("pull_request rule missing")
    else:
        count = pr.get("parameters", {}).get("required_approving_review_count", 0)
        if count < args.min_approvals:
            failures.append(
                f"required_approving_review_count {count} < {args.min_approvals}"
            )

    if doc.get("bypass_actors"):
        failures.append(f"bypass_actors is not empty: {doc.get('bypass_actors')}")

    if rule(rules, "deletion") is None:
        failures.append("deletion rule missing")
    if rule(rules, "non_fast_forward") is None:
        failures.append("non_fast_forward rule missing")

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print("PASS: ruleset enforces non-empty required checks, approvals and no bypass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
