"""Regression tests for the current EU AI Act application timetable."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MILESTONES_PATH = ROOT / "compliance" / "eu_ai_act_milestones.json"


def test_canonical_milestones_match_amended_article_113_and_111():
    source = json.loads(MILESTONES_PATH.read_text(encoding="utf-8"))
    milestones = {item["id"]: item for item in source["milestones"]}

    assert source["base_regulation"] == "Regulation (EU) 2024/1689"
    assert source["amending_regulation"] == "Regulation (EU) 2026/1744"
    assert milestones["selected_article_5_provisions"]["date"] == "2026-12-02"
    assert (
        milestones["pre_existing_synthetic_content_article_50_2"]["date"]
        == "2026-12-02"
    )
    assert milestones["annex_iii_high_risk"]["date"] == "2027-12-02"
    assert milestones["annex_i_high_risk"]["date"] == "2028-08-02"
    assert milestones["public_authority_high_risk"]["date"] == "2030-08-02"
    assert milestones["annex_x_large_scale_it_systems"]["date"] == "2030-12-31"
    assert "system- and operator-specific" in source["applicability_caveat"]


def test_active_plans_use_the_amended_staged_high_risk_timetable():
    plan_one = (ROOT / "GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md").read_text(
        encoding="utf-8"
    )
    plan_two = (ROOT / "GIEN_BACKBONE_PLAN_EDITION2.md").read_text(encoding="utf-8")
    practitioner = (
        ROOT / "docs" / "reports" / "PRACTITIONER_MASTER_REFERENCE_AI_GOVERNANCE.md"
    ).read_text(encoding="utf-8")

    assert "2 December 2027" in plan_one
    assert "2 August 2028" in plan_one
    assert "2 December 2026" in plan_one
    assert "2 August 2030" in plan_one
    assert "2 December 2027" in plan_two
    assert "2 August 2028" in plan_two
    assert "2 August 2027 milestone met" not in plan_one
    assert "Article 6(1) high-risk product date, 2 August 2027" not in plan_two
    assert "ARCHIVAL" in practitioner
    assert "Regulation (EU) 2026/1744" in practitioner
    assert "2 December 2027" in practitioner
    assert "2 August 2028" in practitioner
    assert "31 December 2030" in plan_one
    assert "31 December 2030" in plan_two
    assert "31 December 2030" in practitioner


def test_annex_x_large_scale_it_transition_is_explicitly_scoped():
    source = json.loads(MILESTONES_PATH.read_text(encoding="utf-8"))
    milestones = {item["id"]: item for item in source["milestones"]}
    annex_x = milestones["annex_x_large_scale_it_systems"]

    assert annex_x["date"] == "2030-12-31"
    assert annex_x["provision"] == "Article 111(1)"
    assert "Annex X" in annex_x["scope"]
    assert "before 2 August 2027" in annex_x["scope"]
