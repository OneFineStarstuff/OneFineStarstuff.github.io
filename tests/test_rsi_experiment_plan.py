"""Tests for the deterministic, plan-only GIEN RSI matched-budget planner."""

from __future__ import annotations

import copy
import unittest

from scripts.rsi_experiment_plan import (
    PlanValidationError,
    build_matched_budget_plan,
)


def valid_study() -> dict:
    return {
        "schema_version": "1.0.0",
        "study_id": "RSI-STUDY-000001",
        "claim_id": "C4",
        "created_at": "2026-12-27T05:30:00Z",
        "starting_snapshot": {
            "artifact_id": "agent-base-001",
            "sha384": "a" * 96,
        },
        "base_model": {
            "model_id": "fixed-model",
            "version": "2026-01",
            "sha384": "b" * 96,
        },
        "evaluator": {
            "evaluator_id": "independent-evaluator",
            "version": "v1",
            "sha384": "c" * 96,
        },
        "datasets": {
            "selection": "development-set-v1",
            "confirmatory": "sealed-confirmatory-set-v1",
        },
        "resource_budget": {
            "input_tokens": 100000,
            "output_tokens": 50000,
            "accelerator_seconds": 3600,
            "wall_time_seconds": 7200,
            "tool_calls": 500,
            "human_minutes": 30,
        },
        "seeds": [11, 23, 37],
        "arms": {
            "control": {
                "improver_id": "improver-v1",
                "artifact_sha384": "d" * 96,
            },
            "treatment": {
                "improver_id": "improver-v2",
                "artifact_sha384": "e" * 96,
            },
        },
    }


class TestMatchedBudgetPlan(unittest.TestCase):
    def test_builds_plan_only_manifest_with_paired_runs(self) -> None:
        plan = build_matched_budget_plan(valid_study())

        self.assertEqual(plan["execution_mode"], "plan_only")
        self.assertEqual(plan["execution_status"], "NOT_EXECUTED")
        self.assertEqual(len(plan["paired_runs"]), 3)
        self.assertEqual(
            [pair["seed"] for pair in plan["paired_runs"]],
            [11, 23, 37],
        )

    def test_records_same_start_model_evaluator_and_budget_for_both_arms(self) -> None:
        plan = build_matched_budget_plan(valid_study())

        self.assertEqual(
            plan["controls"]["same_start_snapshot"],
            plan["starting_snapshot"]["sha384"],
        )
        self.assertTrue(plan["controls"]["same_base_model"])
        self.assertTrue(plan["controls"]["same_evaluator"])
        self.assertTrue(plan["controls"]["matched_resource_budget"])

    def test_plan_digest_is_deterministic_for_identical_study_input(self) -> None:
        study = valid_study()

        first = build_matched_budget_plan(study)
        second = build_matched_budget_plan(copy.deepcopy(study))

        self.assertEqual(first["plan_digest_sha384"], second["plan_digest_sha384"])
        self.assertEqual(first["plan_id"], second["plan_id"])

    def test_rejects_unmatched_resource_budgets(self) -> None:
        study = valid_study()
        study["arms"]["treatment"]["resource_budget"] = {
            **study["resource_budget"],
            "output_tokens": 50001,
        }

        with self.assertRaisesRegex(PlanValidationError, "resource budget"):
            build_matched_budget_plan(study)

    def test_rejects_different_starting_snapshot_between_arms(self) -> None:
        study = valid_study()
        study["arms"]["treatment"]["starting_snapshot"] = {
            "artifact_id": "other-start",
            "sha384": "f" * 96,
        }

        with self.assertRaisesRegex(PlanValidationError, "starting snapshot"):
            build_matched_budget_plan(study)

    def test_rejects_different_base_model_between_arms(self) -> None:
        study = valid_study()
        study["arms"]["treatment"]["base_model"] = {
            **study["base_model"],
            "version": "2026-02",
        }

        with self.assertRaisesRegex(PlanValidationError, "base model"):
            build_matched_budget_plan(study)

    def test_rejects_identical_improver_artifacts(self) -> None:
        study = valid_study()
        study["arms"]["treatment"]["artifact_sha384"] = study["arms"]["control"][
            "artifact_sha384"
        ]

        with self.assertRaisesRegex(PlanValidationError, "different improver"):
            build_matched_budget_plan(study)

    def test_rejects_selection_and_confirmatory_dataset_aliasing(self) -> None:
        study = valid_study()
        study["datasets"]["confirmatory"] = study["datasets"]["selection"]

        with self.assertRaisesRegex(PlanValidationError, "distinct datasets"):
            build_matched_budget_plan(study)

    def test_rejects_empty_or_duplicate_seed_lists(self) -> None:
        for seeds in ([], [11, 11]):
            with self.subTest(seeds=seeds):
                study = valid_study()
                study["seeds"] = seeds
                with self.assertRaises(PlanValidationError):
                    build_matched_budget_plan(study)

    def test_rejects_malformed_sha384_values(self) -> None:
        study = valid_study()
        study["evaluator"]["sha384"] = "not-a-digest"

        with self.assertRaisesRegex(PlanValidationError, "SHA-384"):
            build_matched_budget_plan(study)


if __name__ == "__main__":
    unittest.main()
