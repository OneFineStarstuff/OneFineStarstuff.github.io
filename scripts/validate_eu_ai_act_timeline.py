#!/usr/bin/env python3
"""Validate source-controlled EU AI Act application-date blocks in GIEN plans."""
from __future__ import annotations

import argparse
import json
from datetime import date
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = Path("compliance/legal_milestones/eu_ai_act.json")
TARGET_DOCUMENTS = (
    Path("GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md"),
    Path("GIEN_BACKBONE_PLAN_EDITION2.md"),
)
BEGIN_MARKER = "<!-- BEGIN GENERATED EU AI ACT MILESTONE BLOCK -->"
END_MARKER = "<!-- END GENERATED EU AI ACT MILESTONE BLOCK -->"


def load_registry(path: Path) -> dict[str, Any]:
    """Load and minimally validate the machine-readable legal milestone registry."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load milestone registry {path}: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0":
        raise ValueError("registry must be an object with schema_version '1.0'")
    if not payload.get("instrument") or not payload.get("source_checked_on"):
        raise ValueError("registry must identify its instrument and source review date")
    try:
        date.fromisoformat(payload["source_checked_on"])
    except (TypeError, ValueError) as exc:
        raise ValueError("source_checked_on must be an ISO date") from exc

    sources = payload.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("registry must include at least one primary source")
    if any(
        not isinstance(source, dict)
        or not isinstance(source.get("label"), str)
        or not source["label"].strip()
        or "eur-lex.europa.eu" not in source.get("url", "")
        for source in sources
    ):
        raise ValueError("each legal source must have a label and official EUR-Lex URL")

    milestones = payload.get("milestones")
    if not isinstance(milestones, list) or not milestones:
        raise ValueError("registry must include milestones")
    ids: set[str] = set()
    for milestone in milestones:
        if not isinstance(milestone, dict):
            raise ValueError("each milestone must be an object")
        for key in ("id", "date", "label", "provision", "scope"):
            if not isinstance(milestone.get(key), str) or not milestone[key].strip():
                raise ValueError(f"each milestone must have non-empty {key}")
        if milestone["id"] in ids:
            raise ValueError(f"duplicate milestone id: {milestone['id']}")
        ids.add(milestone["id"])
        try:
            date.fromisoformat(milestone["date"])
        except ValueError as exc:
            raise ValueError(
                f"milestone {milestone['id']} date must be an ISO date"
            ) from exc

    required_ids = {
        "general_application",
        "article_5_amendments",
        "article_50_2_transition",
        "annex_iii_high_risk",
        "annex_i_high_risk",
        "public_authority_high_risk",
    }
    missing = required_ids - ids
    if missing:
        raise ValueError(
            f"registry is missing required milestone ids: {sorted(missing)}"
        )
    return payload


def _display_date(iso_date: str) -> str:
    parsed = date.fromisoformat(iso_date)
    return f"{parsed.day} {parsed.strftime('%B %Y')}"


def render_block(registry: dict[str, Any]) -> str:
    """Render the same dated legal summary for each canonical implementation plan."""
    # Python's stable sort preserves source order for same-date milestones.
    milestones = sorted(registry["milestones"], key=lambda item: item["date"])
    lines = [
        BEGIN_MARKER,
        "**Amended EU AI Act application-date matrix (source-controlled):**",
        "",
        "| Date | Milestone | Legal provision | Scope and boundary |",
        "| --- | --- | --- | --- |",
    ]
    for item in milestones:
        lines.append(
            f"| {_display_date(item['date'])} | {item['label']} | "
            f"{item['provision']} | {item['scope']} |"
        )

    lines.extend(
        [
            "",
            "**Interpretation control:** The general application date of 2 August 2026 "
            "is not the application date for every high-risk obligation. The Chapter III, "
            "Sections 1–3 dates are staged separately for Annex III / Article 6(2) "
            "systems and Annex I / Article 6(1) systems. Determine applicability from "
            "the system classification, operator role, sector rules, and transitional "
            "provisions; this matrix is not a legal opinion.",
            "",
            "**Primary sources:**",
        ]
    )
    for source in registry["sources"]:
        lines.append(f"- [{source['label']}]({source['url']})")
    lines.append(f"<!-- Source checked: {registry['source_checked_on']} -->")
    lines.append(END_MARKER)
    return "\n".join(lines)


def validate_marked_block(text: str, expected_block: str, path: str) -> list[str]:
    """Require exactly one current generated block in a human-readable document."""
    if text.count(BEGIN_MARKER) != 1 or text.count(END_MARKER) != 1:
        return [f"{path}: expected exactly one generated milestone block"]

    start = text.index(BEGIN_MARKER)
    try:
        end = text.index(END_MARKER, start) + len(END_MARKER)
    except ValueError:
        return [
            f"{path}: generated milestone end marker appears before its start marker"
        ]
    observed = text[start:end]
    if observed != expected_block:
        return [f"{path}: generated milestone block is stale"]
    return []


def validate_repository(root: Path = ROOT) -> list[str]:
    """Check registry provenance and both canonical plans against its rendered block."""
    try:
        registry = load_registry(root / REGISTRY_PATH)
    except ValueError as exc:
        return [str(exc)]

    expected = render_block(registry)
    errors: list[str] = []
    for relative_path in TARGET_DOCUMENTS:
        path = root / relative_path
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{relative_path}: cannot read document ({exc})")
            continue
        errors.extend(validate_marked_block(text, expected, str(relative_path)))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument(
        "--check", action="store_true", help="check registry/document synchronization"
    )
    args = parser.parse_args()

    errors = validate_repository(args.root.resolve())
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1

    print(
        "PASS: EU AI Act legal milestone registry and canonical plan blocks are synchronized."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
