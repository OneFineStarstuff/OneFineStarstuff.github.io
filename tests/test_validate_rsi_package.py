"""Tests for the GIEN-RSI-01 package validator."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any, ClassVar

import yaml
from scripts.validate_rsi_package import (
    validate_experiment_instance,
    validate_policy_document,
    validate_rsi_package,
)

ROOT = Path(__file__).resolve().parents[1]
RSI_DIR = ROOT / "docs" / "rsi"


class TestRsiPackageValidation(unittest.TestCase):
    def test_validates_the_complete_package_including_plan_fixture(self) -> None:
        self.assertEqual(validate_rsi_package(ROOT), [])


class TestRsiExperimentSchema(unittest.TestCase):
    schema: ClassVar[dict[str, Any]]
    example: ClassVar[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(
            (RSI_DIR / "RSI-EXPERIMENT.schema.json").read_text(encoding="utf-8")
        )
        cls.example = json.loads(
            (RSI_DIR / "examples" / "valid_experiment.json").read_text(encoding="utf-8")
        )

    def test_accepts_the_non_executed_example_record(self) -> None:
        errors = validate_experiment_instance(self.schema, self.example)
        self.assertEqual(errors, [])

    def test_rejects_a_malformed_sha384_digest(self) -> None:
        record = copy.deepcopy(self.example)
        record["candidate"]["sha384"] = "not-a-sha384-digest"

        errors = validate_experiment_instance(self.schema, record)

        self.assertTrue(errors)

    def test_rejects_an_undeclared_claim_identifier(self) -> None:
        record = copy.deepcopy(self.example)
        record["claim_ids"] = ["C6"]

        errors = validate_experiment_instance(self.schema, record)

        self.assertTrue(errors)

    def test_rejects_an_unrecognized_top_level_field(self) -> None:
        record = copy.deepcopy(self.example)
        record["self_approval"] = True

        errors = validate_experiment_instance(self.schema, record)

        self.assertTrue(errors)


class TestRsiGovernancePolicy(unittest.TestCase):
    policy: ClassVar[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = yaml.safe_load(
            (RSI_DIR / "RSI-GOVERNANCE-POLICY.yaml").read_text(encoding="utf-8")
        )

    def test_policy_defaults_to_deny(self) -> None:
        self.assertEqual(validate_policy_document(self.policy), [])

    def test_rejects_research_agent_write_access_to_governance_kernel(self) -> None:
        policy = copy.deepcopy(self.policy)
        policy["protected_resources"]["governance_kernel"][
            "agent_write_access"
        ] = "allowed"

        errors = validate_policy_document(policy)

        self.assertTrue(errors)

    def test_rejects_research_agent_access_to_evaluator_secrets(self) -> None:
        policy = copy.deepcopy(self.policy)
        policy["protected_resources"]["evaluator_source_and_secrets"][
            "agent_read_access"
        ] = "allowed"

        errors = validate_policy_document(policy)

        self.assertTrue(errors)

    def test_rejects_enabling_model_weight_or_training_changes_in_initial_scope(
        self,
    ) -> None:
        policy = copy.deepcopy(self.policy)
        policy["initial_scope"]["model_weight_or_training_algorithm_changes"][
            "enabled"
        ] = True

        errors = validate_policy_document(policy)

        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
