"""Regression tests for the assurance qualification of PQC crosswalk evidence."""
from __future__ import annotations

import sys
from pathlib import Path

OSCAL_DIR = Path(__file__).resolve().parents[1] / "governance_artifacts" / "oscal"
sys.path.insert(0, str(OSCAL_DIR))

import crosswalk_common as cc  # noqa: E402
import generate_annex_iv_dossier as annex  # noqa: E402


def test_local_crypto_test_does_not_satisfy_hybrid_worm_control() -> None:
    entry = {
        "live_evidence": {
            "passed": True,
            "command": "python3 -m pytest governance_artifacts/kafka/test_pqc_worm_logger_v2.py -q",
            "satisfies_control": False,
        }
    }

    assert cc.status_for([entry]) == "PARTIAL"


def test_qualifying_runnable_check_can_satisfy_control() -> None:
    entry = {
        "live_evidence": {
            "passed": True,
            "command": "python3 -m pytest example_test.py -q",
            "satisfies_control": True,
        }
    }

    assert cc.status_for([entry]) == "SATISFIED"


def test_failed_runnable_check_remains_partial() -> None:
    entry = {
        "live_evidence": {
            "passed": False,
            "command": "python3 -m pytest example_test.py -q",
            "satisfies_control": True,
        }
    }

    assert cc.status_for([entry]) == "PARTIAL"


def test_partial_when_one_mapped_control_is_unverified() -> None:
    entries = [
        {
            "live_evidence": {
                "passed": True,
                "command": "python3 -m pytest passing_control.py -q",
                "satisfies_control": True,
            }
        },
        {
            "live_evidence": {
                "passed": None,
                "command": None,
                "satisfies_control": False,
            }
        },
    ]

    assert cc.status_for(entries) == "PARTIAL"



def test_annex_iv_requires_every_mapped_control_to_pass() -> None:
    evidence = [
        {
            "passed": True,
            "command": "python3 -m pytest passing_control.py -q",
            "satisfies_control": True,
        },
        {
            "passed": None,
            "command": None,
            "satisfies_control": False,
        },
    ]

    assert annex.section_evidence_status(evidence) == "PARTIAL"


def test_annex_iv_local_pqc_supporting_check_is_not_control_satisfaction() -> None:
    evidence = [
        {
            "passed": True,
            "command": "python3 -m pytest local_pqc_harness.py -q",
            "satisfies_control": False,
        }
    ]

    assert annex.section_evidence_status(evidence) == "PARTIAL"


def test_annex_iv_reports_satisfied_only_for_complete_evidence() -> None:
    evidence = [
        {
            "passed": True,
            "command": "python3 -m pytest control_a.py -q",
            "satisfies_control": True,
        },
        {
            "passed": True,
            "command": "python3 -m pytest control_b.py -q",
            "satisfies_control": True,
        },
    ]

    assert annex.section_evidence_status(evidence) == "SATISFIED"


def test_annex_iv_reports_pending_when_only_organisational_evidence_exists() -> None:
    evidence = [
        {
            "passed": None,
            "command": None,
            "satisfies_control": False,
        }
    ]

    assert annex.section_evidence_status(evidence) == "PENDING-EVIDENCE"
