"""Regression tests for the RSI claim-lifecycle validator (expiry, withdrawal, supersession)."""

from __future__ import annotations

import copy
import json
import unittest
from datetime import datetime
from pathlib import Path

from scripts import rsi_claim_lifecycle as lifecycle

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "docs" / "rsi" / "examples" / "claim_register.json"
REFERENCE_TIME = "2027-01-01T09:00:00Z"


def load_example() -> list[dict]:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


class ClaimLifecycleTests(unittest.TestCase):
    def test_example_register_is_well_formed_at_reference_time(self) -> None:
        claims = load_example()
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertEqual(errors, [])
        self.assertTrue(all(c["illustrative_only"] for c in claims))

    def test_only_active_non_illustrative_claims_are_citable(self) -> None:
        claims = load_example()
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertEqual(errors, [])
        self.assertEqual(statuses["RSI-CLAIM-0001"], "active")
        self.assertEqual(statuses["RSI-CLAIM-0002"], "lapsed")
        self.assertEqual(statuses["RSI-CLAIM-0003"], "withdrawn")
        # Illustrative claims are never citable, even when active.
        self.assertEqual(lifecycle.citable_claim_ids(claims, statuses), [])

    def test_active_non_illustrative_claim_is_citable(self) -> None:
        claims = load_example()
        claims[0]["illustrative_only"] = False
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertEqual(errors, [])
        self.assertEqual(
            lifecycle.citable_claim_ids(claims, statuses), ["RSI-CLAIM-0001"]
        )

    def test_clock_expiry_overrides_declared_active_status(self) -> None:
        claims = load_example()
        claims[0]["illustrative_only"] = False
        claims[0]["expires_at"] = "2026-12-31T09:00:00Z"
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertEqual(statuses["RSI-CLAIM-0001"], "lapsed")
        self.assertTrue(any("declared active but expires_at" in e for e in errors))
        self.assertEqual(lifecycle.citable_claim_ids(claims, statuses), [])

    def test_claim_expires_exactly_at_expiry_timestamp(self) -> None:
        claim = load_example()[0]
        at_expiry = datetime.fromisoformat("2027-03-31T09:00:00+00:00")
        self.assertEqual(lifecycle.effective_status(claim, at_expiry), "lapsed")

    def test_claim_before_issue_is_scheduled_not_active(self) -> None:
        claims = load_example()
        claims[0]["issued_at"] = "2027-02-01T09:00:00Z"
        claims[0]["expires_at"] = "2027-05-01T09:00:00Z"
        claims = claims[:1]
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertEqual(errors, [])
        self.assertEqual(statuses["RSI-CLAIM-0001"], "scheduled")
        self.assertEqual(lifecycle.citable_claim_ids(claims, statuses), [])

    def test_terminal_status_is_historical_from_status_changed_at(self) -> None:
        claims = load_example()
        withdrawn = claims[2]  # status_changed_at 2026-12-20T12:00:00Z
        before = datetime.fromisoformat("2026-12-19T00:00:00+00:00")
        after = datetime.fromisoformat("2026-12-21T00:00:00+00:00")
        self.assertEqual(lifecycle.effective_status(withdrawn, before), "active")
        self.assertEqual(lifecycle.effective_status(withdrawn, after), "withdrawn")
        errors, statuses = lifecycle.validate_claim_register(
            claims, "2026-12-19T00:00:00Z"
        )
        self.assertEqual(errors, [])
        self.assertEqual(statuses["RSI-CLAIM-0003"], "active")

    def test_invalid_declared_status_is_never_citable(self) -> None:
        claims = load_example()
        claims[0]["illustrative_only"] = False
        claims[0]["status"] = "approved"
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertTrue(any(".status must be one of" in e for e in errors))
        self.assertEqual(statuses["RSI-CLAIM-0001"], "invalid")
        self.assertEqual(lifecycle.citable_claim_ids(claims, statuses), [])

    def test_unhashable_enum_values_report_errors_instead_of_crashing(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim.update(
            claim_class=["A1"],
            readiness_level={"level": "E0"},
            owner_role=["system_owner"],
            reviewer_role={"role": "governance_service"},
            approver_role=["human_release_authority"],
            status=["active"],
        )
        errors, statuses = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        joined = "\n".join(errors)
        self.assertIn(".claim_class must be one of", joined)
        self.assertIn(".readiness_level must be one of", joined)
        self.assertIn(".owner_role is not a recognised role", joined)
        self.assertIn(".status must be one of", joined)
        self.assertEqual(statuses["RSI-CLAIM-0001"], "invalid")

    def test_a3_cannot_review_or_approve_own_claim(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim.update(
            claim_class="A3",
            readiness_level="E2",
            owner_role="independent_evaluator",
            reviewer_role="independent_evaluator",
            approver_role="independent_evaluator",
        )
        errors, _ = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        self.assertTrue(any("reviewer_role must differ" in e for e in errors))
        self.assertTrue(any("approver_role must differ" in e for e in errors))
        self.assertTrue(any("cannot be an independent assurer" in e for e in errors))

    def test_a3_requires_independent_reviewer(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim.update(
            claim_class="A3",
            readiness_level="E2",
            owner_role="system_owner",
            reviewer_role="governance_service",
            approver_role="human_release_authority",
        )
        errors, _ = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        self.assertTrue(
            any("A3 claims need an independent reviewer" in e for e in errors)
        )

        claim["reviewer_role"] = "independent_evaluator"
        errors, _ = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        self.assertEqual(errors, [])

    def test_a1_cannot_support_e2(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim["readiness_level"] = "E2"
        errors, _ = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        self.assertTrue(any("cannot support readiness level E2" in e for e in errors))
        self.assertTrue(any("E2-E4 require A3" in e for e in errors))

    def test_validation_failed_claim_is_never_citable(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim["illustrative_only"] = False
        claim["readiness_level"] = "E4"  # A1 can carry at most E0
        errors, statuses = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        self.assertTrue(any("cannot support readiness level E4" in e for e in errors))
        self.assertEqual(statuses["RSI-CLAIM-0001"], "rejected")
        self.assertEqual(lifecycle.citable_claim_ids([claim], statuses), [])

    def test_withdrawn_requires_reason_and_timestamp(self) -> None:
        claim = copy.deepcopy(load_example()[2])
        claim.pop("status_reason")
        claim.pop("status_changed_at")
        errors, _ = lifecycle.validate_claim_register([claim], REFERENCE_TIME)
        self.assertTrue(any("status_reason" in e for e in errors))
        self.assertTrue(any("status_changed_at" in e for e in errors))

    def test_superseded_requires_known_successor_and_no_cycle(self) -> None:
        claims = load_example()[:2]
        claims[0]["status"] = "superseded"
        claims[0]["status_reason"] = "Replaced by a refreshed claim."
        claims[0]["status_changed_at"] = "2026-12-30T09:00:00Z"
        claims[0]["superseded_by"] = "RSI-CLAIM-9999"
        errors, _ = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertTrue(
            any("superseded_by must name another claim" in e for e in errors)
        )

        claims = load_example()[:2]
        for c, nxt in zip(claims, ["RSI-CLAIM-0002", "RSI-CLAIM-0001"]):
            c["status"] = "superseded"
            c["status_reason"] = "Cycle test."
            c["status_changed_at"] = "2026-12-30T09:00:00Z"
            c["superseded_by"] = nxt
        errors, _ = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertTrue(any("supersession cycle" in e for e in errors))

    def test_duplicate_ids_and_non_list_rejected(self) -> None:
        claims = load_example()
        claims[0]["illustrative_only"] = False
        twin = copy.deepcopy(claims[0])
        claims.append(twin)
        errors, statuses = lifecycle.validate_claim_register(claims, REFERENCE_TIME)
        self.assertTrue(any("duplicate claim_id" in e for e in errors))
        self.assertEqual(statuses["RSI-CLAIM-0001"], "rejected")
        self.assertEqual(lifecycle.citable_claim_ids(claims, statuses), [])
        # Even if a caller passes hand-built statuses, duplicates stay uncitable.
        self.assertEqual(
            lifecycle.citable_claim_ids(claims, {"RSI-CLAIM-0001": "active"}), []
        )
        errors, statuses = lifecycle.validate_claim_register(
            {"not": "a list"}, REFERENCE_TIME
        )
        self.assertEqual(statuses, {})
        self.assertTrue(errors)

    def test_as_of_must_be_timezone_aware(self) -> None:
        with self.assertRaises(lifecycle.ClaimLifecycleError):
            lifecycle.validate_claim_register(load_example(), "2027-01-01T09:00:00")

    def test_validator_never_reads_wall_clock(self) -> None:
        source = (ROOT / "scripts" / "rsi_claim_lifecycle.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("now(", source)
        self.assertNotIn("utcnow", source)


if __name__ == "__main__":
    unittest.main()
