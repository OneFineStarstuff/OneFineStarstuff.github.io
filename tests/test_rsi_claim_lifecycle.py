"""Regression tests for the RSI claim-lifecycle validator (expiry, withdrawal, supersession)."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from scripts import rsi_claim_lifecycle as lifecycle

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "docs" / "rsi" / "examples" / "claim_register.json"


def load_example() -> list[dict]:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


class ClaimLifecycleTests(unittest.TestCase):
    def test_example_register_is_well_formed_at_reference_time(self) -> None:
        claims = load_example()
        errors, statuses = lifecycle.validate_claim_register(
            claims, "2027-01-01T09:00:00Z"
        )
        self.assertEqual(errors, [])
        self.assertTrue(all(c["illustrative_only"] for c in claims))

    def test_only_active_claims_are_citable(self) -> None:
        errors, statuses = lifecycle.validate_claim_register(
            load_example(), "2027-01-01T09:00:00Z"
        )
        self.assertEqual(errors, [])
        self.assertEqual(statuses["RSI-CLAIM-0001"], "active")
        self.assertEqual(statuses["RSI-CLAIM-0002"], "lapsed")
        self.assertEqual(statuses["RSI-CLAIM-0003"], "withdrawn")
        self.assertEqual(lifecycle.citable_claim_ids(statuses), ["RSI-CLAIM-0001"])

    def test_clock_expiry_overrides_declared_active_status(self) -> None:
        claims = load_example()
        claims[0]["expires_at"] = "2026-12-31T09:00:00Z"
        errors, statuses = lifecycle.validate_claim_register(
            claims, "2027-01-01T09:00:00Z"
        )
        self.assertEqual(statuses["RSI-CLAIM-0001"], "lapsed")
        self.assertTrue(any("declared active but expires_at" in e for e in errors))
        self.assertNotIn("RSI-CLAIM-0001", lifecycle.citable_claim_ids(statuses))

    def test_claim_expires_exactly_at_expiry_timestamp(self) -> None:
        from datetime import datetime

        claim = load_example()[0]
        at_expiry = datetime.fromisoformat("2027-03-31T09:00:00+00:00")
        self.assertEqual(lifecycle.effective_status(claim, at_expiry), "lapsed")

    def test_claim_before_issue_is_scheduled_not_active(self) -> None:
        claims = load_example()
        claims[0]["issued_at"] = "2027-02-01T09:00:00Z"
        claims[0]["expires_at"] = "2027-05-01T09:00:00Z"
        claims = claims[:1]
        errors, statuses = lifecycle.validate_claim_register(
            claims, "2027-01-01T09:00:00Z"
        )
        self.assertEqual(errors, [])
        self.assertEqual(statuses["RSI-CLAIM-0001"], "scheduled")
        self.assertEqual(lifecycle.citable_claim_ids(statuses), [])

    def test_a3_cannot_review_or_approve_own_claim(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim.update(
            claim_class="A3",
            readiness_level="E2",
            owner_role="independent_evaluator",
            reviewer_role="independent_evaluator",
            approver_role="independent_evaluator",
        )
        errors, _ = lifecycle.validate_claim_register([claim], "2027-01-01T09:00:00Z")
        self.assertTrue(any("reviewer_role must differ" in e for e in errors))
        self.assertTrue(any("approver_role must differ" in e for e in errors))
        self.assertTrue(any("cannot be an independent assurer" in e for e in errors))

    def test_a1_cannot_support_e2(self) -> None:
        claim = copy.deepcopy(load_example()[0])
        claim["readiness_level"] = "E2"
        errors, _ = lifecycle.validate_claim_register([claim], "2027-01-01T09:00:00Z")
        self.assertTrue(any("cannot support readiness level E2" in e for e in errors))
        self.assertTrue(any("E2-E4 require A3" in e for e in errors))

    def test_withdrawn_requires_reason_and_timestamp(self) -> None:
        claim = copy.deepcopy(load_example()[2])
        claim.pop("status_reason")
        claim.pop("status_changed_at")
        errors, _ = lifecycle.validate_claim_register([claim], "2027-01-01T09:00:00Z")
        self.assertTrue(any("status_reason" in e for e in errors))
        self.assertTrue(any("status_changed_at" in e for e in errors))

    def test_superseded_requires_known_successor_and_no_cycle(self) -> None:
        claims = load_example()[:2]
        claims[0]["status"] = "superseded"
        claims[0]["status_reason"] = "Replaced by a refreshed claim."
        claims[0]["status_changed_at"] = "2026-12-30T09:00:00Z"
        claims[0]["superseded_by"] = "RSI-CLAIM-9999"
        errors, _ = lifecycle.validate_claim_register(claims, "2027-01-01T09:00:00Z")
        self.assertTrue(
            any("superseded_by must name another claim" in e for e in errors)
        )

        claims = load_example()[:2]
        for c, nxt in zip(claims, ["RSI-CLAIM-0002", "RSI-CLAIM-0001"]):
            c["status"] = "superseded"
            c["status_reason"] = "Cycle test."
            c["status_changed_at"] = "2026-12-30T09:00:00Z"
            c["superseded_by"] = nxt
        errors, _ = lifecycle.validate_claim_register(claims, "2027-01-01T09:00:00Z")
        self.assertTrue(any("supersession cycle" in e for e in errors))

    def test_duplicate_ids_and_non_list_rejected(self) -> None:
        claims = load_example()
        claims.append(copy.deepcopy(claims[0]))
        errors, _ = lifecycle.validate_claim_register(claims, "2027-01-01T09:00:00Z")
        self.assertTrue(any("duplicate claim_id" in e for e in errors))
        errors, statuses = lifecycle.validate_claim_register(
            {"not": "a list"}, "2027-01-01T09:00:00Z"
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
