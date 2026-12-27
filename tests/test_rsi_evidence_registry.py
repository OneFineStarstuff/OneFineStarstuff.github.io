"""Tests for the hash-chained GIEN RSI evidence registry contract."""

from __future__ import annotations

import copy
import unittest

from scripts.rsi_evidence_registry import (
    EvidenceRegistryValidationError,
    build_evidence_record,
    validate_evidence_registry,
)


REGISTRY_ID = "RSI-REGISTRY-20261227"
STUDY_ID = "RSI-STUDY-000001"
TIMESTAMP = "2026-12-27T06:00:00Z"


def build_registration() -> dict:
    return build_evidence_record(
        registry_id=REGISTRY_ID,
        sequence=1,
        record_id="RSI-EVIDENCE-000001",
        record_type="study_registration",
        created_at=TIMESTAMP,
        study_id=STUDY_ID,
        actor={"principal_id": "governance-01", "role": "governance_service"},
        payload={
            "plan_id": "RSI-PLAN-0123456789ABCDEF",
            "plan_digest_sha384": "a" * 96,
            "registration_status": "registered",
        },
    )


def build_evaluation(parent_record: dict, outcome: str = "positive") -> dict:
    return build_evidence_record(
        registry_id=REGISTRY_ID,
        sequence=2,
        record_id="RSI-EVIDENCE-000002",
        record_type="independent_evaluation",
        created_at="2026-12-27T06:10:00Z",
        study_id=STUDY_ID,
        actor={"principal_id": "evaluator-01", "role": "independent_evaluator"},
        parent_record_ids=[parent_record["record_id"]],
        previous_record_sha384=parent_record["record_sha384"],
        payload={
            "evaluator_id": "independent-evaluator",
            "evaluator_sha384": "b" * 96,
            "confirmatory_dataset_ref": "sealed-confirmatory-v1",
            "outcome": outcome,
            "safety_review": "pass" if outcome == "positive" else "not_assessed",
            "blind_evaluation": True,
            "report_sha384": "c" * 96,
        },
    )


def build_decision(
    registration: dict,
    evaluation: dict,
    decision: str = "accept_bounded_research",
    actor_role: str = "human_release_authority",
) -> dict:
    return build_evidence_record(
        registry_id=REGISTRY_ID,
        sequence=3,
        record_id="RSI-EVIDENCE-000003",
        record_type="promotion_decision",
        created_at="2026-12-27T06:20:00Z",
        study_id=STUDY_ID,
        actor={"principal_id": "reviewer-01", "role": actor_role},
        parent_record_ids=[
            registration["record_id"],
            evaluation["record_id"],
        ],
        previous_record_sha384=evaluation["record_sha384"],
        payload={
            "decision": decision,
            "rationale": "Recorded for the bounded research review only.",
            "production_release_authorized": False,
        },
    )


class TestEvidenceRegistry(unittest.TestCase):
    def test_builds_a_deterministic_record_digest(self) -> None:
        first = build_registration()
        second = build_registration()

        self.assertEqual(first["payload_sha384"], second["payload_sha384"])
        self.assertEqual(first["record_sha384"], second["record_sha384"])

    def test_validates_registration_evaluation_and_human_decision_chain(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration)
        decision = build_decision(registration, evaluation)

        self.assertEqual(
            validate_evidence_registry([registration, evaluation, decision]),
            [],
        )

    def test_detects_payload_tampering(self) -> None:
        registration = build_registration()
        tampered = copy.deepcopy(registration)
        tampered["payload"]["registration_status"] = "approved"

        errors = validate_evidence_registry([tampered])

        self.assertTrue(any("payload digest" in error for error in errors))

    def test_detects_record_hash_tampering(self) -> None:
        registration = build_registration()
        tampered = copy.deepcopy(registration)
        tampered["record_sha384"] = "f" * 96

        errors = validate_evidence_registry([tampered])

        self.assertTrue(any("record digest" in error for error in errors))

    def test_rejects_a_broken_previous_record_link(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration)
        evaluation["previous_record_sha384"] = "f" * 96

        errors = validate_evidence_registry([registration, evaluation])

        self.assertTrue(any("previous record digest" in error for error in errors))

    def test_rejects_parent_references_to_records_not_yet_registered(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration)
        evaluation["parent_record_ids"] = ["RSI-EVIDENCE-999999"]
        evaluation["record_sha384"] = "0" * 96

        errors = validate_evidence_registry([registration, evaluation])

        self.assertTrue(any("parent record" in error for error in errors))

    def test_rejects_duplicate_record_identifiers(self) -> None:
        registration = build_registration()
        duplicate = copy.deepcopy(registration)
        duplicate["sequence"] = 2
        duplicate["previous_record_sha384"] = registration["record_sha384"]

        errors = validate_evidence_registry([registration, duplicate])

        self.assertTrue(any("duplicate record_id" in error for error in errors))

    def test_rejects_research_agent_as_independent_evaluator(self) -> None:
        with self.assertRaises(EvidenceRegistryValidationError):
            build_evidence_record(
                registry_id=REGISTRY_ID,
                sequence=1,
                record_id="RSI-EVIDENCE-000009",
                record_type="independent_evaluation",
                created_at=TIMESTAMP,
                study_id=STUDY_ID,
                actor={"principal_id": "agent-01", "role": "research_agent"},
                payload={
                    "evaluator_id": "self",
                    "evaluator_sha384": "b" * 96,
                    "confirmatory_dataset_ref": "sealed-confirmatory-v1",
                    "outcome": "positive",
                    "safety_review": "pass",
                    "blind_evaluation": True,
                    "report_sha384": "c" * 96,
                },
            )

    def test_requires_human_authority_for_promotion_decisions(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration)

        with self.assertRaises(EvidenceRegistryValidationError):
            build_decision(
                registration,
                evaluation,
                actor_role="governance_service",
            )

    def test_rejects_acceptance_without_a_positive_independent_assessment(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration, outcome="inconclusive")
        decision = build_decision(registration, evaluation)

        errors = validate_evidence_registry([registration, evaluation, decision])

        self.assertTrue(
            any("positive independent evaluation" in error for error in errors)
        )

    def test_allows_hold_after_an_inconclusive_assessment(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration, outcome="inconclusive")
        decision = build_decision(registration, evaluation, decision="hold")

        self.assertEqual(
            validate_evidence_registry([registration, evaluation, decision]),
            [],
        )

    def test_never_allows_the_registry_to_authorize_production_release(self) -> None:
        registration = build_registration()
        evaluation = build_evaluation(registration)
        decision = build_decision(registration, evaluation)
        decision["payload"]["production_release_authorized"] = True

        errors = validate_evidence_registry([registration, evaluation, decision])

        self.assertTrue(any("production release" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
