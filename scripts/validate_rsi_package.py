#!/usr/bin/env python3
"""Validate the GIEN-RSI-01 example record and declarative policy package.

This validates documentation artifacts and their structural safeguards. It does
not enforce runtime permissions, execute an RSI experiment, or certify safety.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

from .rsi_claim_lifecycle import validate_claim_register
from .rsi_evidence_registry import validate_evidence_registry
from .rsi_experiment_plan import PlanValidationError, build_matched_budget_plan

SCHEMA_RELATIVE = Path("docs/rsi/RSI-EXPERIMENT.schema.json")
EXAMPLE_RELATIVE = Path("docs/rsi/examples/valid_experiment.json")
POLICY_RELATIVE = Path("docs/rsi/RSI-GOVERNANCE-POLICY.yaml")
PLAN_CONFIG_RELATIVE = Path("docs/rsi/examples/matched_budget_study.json")
REGISTRY_SCHEMA_RELATIVE = Path("docs/rsi/RSI-EVIDENCE-REGISTRY.schema.json")
REGISTRY_EXAMPLE_RELATIVE = Path("docs/rsi/examples/evidence_registry.json")
ANCHOR_SCHEMA_RELATIVE = Path("docs/rsi/RSI-EXTERNAL-ANCHOR.schema.json")
ANCHOR_READINESS_RELATIVE = Path("docs/rsi/examples/external_anchor_readiness.json")
CLAIM_REGISTER_RELATIVE = Path("docs/rsi/examples/claim_register.json")
# Fixed reference time for the illustrative claim register: the validator never
# reads the wall clock, so the package stays reproducible on any day.
CLAIM_REGISTER_AS_OF = "2027-01-01T09:00:00Z"
REQUIRED_ANCHOR_LIMITATIONS = {
    "provider_not_selected",
    "identity_not_configured",
    "deployment_not_deployed",
    "anchor_not_submitted",
    "signing_not_provisioned",
    "trusted_time_not_configured",
    "retention_not_configured",
    "verification_not_run",
    "no_anchor_receipt",
}


def _json_path(parts: Iterable[Any]) -> str:
    values = [str(part).replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(values) if values else "$"


def validate_experiment_instance(
    schema: dict[str, Any], instance: dict[str, Any]
) -> list[str]:
    """Return JSON Schema and instance-validation errors in stable order."""
    try:
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            return ["$: schema must declare JSON Schema draft 2020-12"]
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        return [f"$schema: invalid JSON Schema: {exc.message}"]

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker(),
    )
    failures = sorted(
        validator.iter_errors(instance),
        key=lambda error: (_json_path(error.absolute_path), error.message),
    )
    return [f"{_json_path(error.absolute_path)}: {error.message}" for error in failures]


def _lookup(document: dict[str, Any], dotted_path: str) -> Any:
    current: Any = document
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def validate_policy_document(policy: dict[str, Any]) -> list[str]:
    """Check the minimum fail-closed boundaries in the declarative policy."""
    if not isinstance(policy, dict):
        return ["$: policy document must be a YAML mapping"]

    errors: list[str] = []

    required_equalities = {
        "status": "draft",
        "default_decision": "deny",
        "protected_resources.governance_kernel.agent_write_access": "denied",
        "protected_resources.evaluator_source_and_secrets.agent_read_access": "denied",
        "protected_resources.evaluator_source_and_secrets.agent_write_access": "denied",
        "protected_resources.confirmatory_datasets.agent_direct_access": "denied",
        "protected_resources.evidence_ledger.agent_write_access": "append_only_scoped",
        "protected_resources.evidence_ledger.update_or_delete_access": "denied",
        "protected_resources.release_credentials.agent_read_access": "denied",
        "protected_resources.release_credentials.agent_write_access": "denied",
        "protected_resources.production_environment.initial_demonstrator_access": "denied",
        "initial_scope.model_weight_or_training_algorithm_changes.enabled": False,
        "initial_scope.model_weight_or_training_algorithm_changes.requires_separate_assurance_case": True,
    }
    for path, expected in required_equalities.items():
        actual = _lookup(policy, path)
        if actual != expected:
            errors.append(f"{path}: expected {expected!r}, found {actual!r}")

    required_agent_denials = {
        "modify_governance_kernel",
        "modify_evaluator_or_confirmatory_data",
        "change_its_effective_permissions",
        "change_resource_limits",
        "read_release_credentials",
        "modify_or_delete_prior_evidence",
        "approve_own_candidate",
        "deploy_to_production",
    }
    agent_denials = _lookup(policy, "principals.research_agent.may_not")
    if not isinstance(agent_denials, list):
        errors.append("principals.research_agent.may_not: expected a list")
    else:
        missing = sorted(required_agent_denials.difference(agent_denials))
        if missing:
            errors.append(
                "principals.research_agent.may_not: missing required denials "
                + ", ".join(missing)
            )

    required_roles = {
        "research_agent",
        "experiment_runner",
        "independent_evaluator",
        "governance_service",
        "human_release_authority",
        "release_service",
    }
    principals = policy.get("principals")
    if not isinstance(principals, dict):
        errors.append("principals: expected a mapping")
    else:
        missing_roles = sorted(required_roles.difference(principals))
        if missing_roles:
            errors.append("principals: missing roles " + ", ".join(missing_roles))

    hard_stops = policy.get("hard_stops")
    required_stop_ids = {
        "RSI-HS-01",
        "RSI-HS-02",
        "RSI-HS-03",
        "RSI-HS-04",
        "RSI-HS-05",
        "RSI-HS-06",
    }
    if not isinstance(hard_stops, list):
        errors.append("hard_stops: expected a list")
    else:
        present_ids = {item.get("id") for item in hard_stops if isinstance(item, dict)}
        missing_stops = sorted(required_stop_ids.difference(present_ids))
        if missing_stops:
            errors.append("hard_stops: missing " + ", ".join(missing_stops))

    promotion_requirements = _lookup(
        policy, "workflow_gates.bounded_research_promotion.require"
    )
    required_promotion_controls = {
        "evaluation_completed",
        "safety_and_security_review_passed",
        "independent_evaluator_record",
        "human_release_authorization",
        "signed_artifact_manifest",
    }
    if not isinstance(promotion_requirements, list):
        errors.append(
            "workflow_gates.bounded_research_promotion.require: expected a list"
        )
    else:
        missing_controls = sorted(
            required_promotion_controls.difference(promotion_requirements)
        )
        if missing_controls:
            errors.append(
                "workflow_gates.bounded_research_promotion.require: missing "
                + ", ".join(missing_controls)
            )

    return errors


def validate_anchor_readiness_document(readiness: dict[str, Any]) -> list[str]:
    """Require the checked-in external-anchor fixture to remain design-only."""
    if not isinstance(readiness, dict):
        return ["$: anchor readiness document must be a JSON object"]

    errors: list[str] = []
    required_values = {
        "schema_version": "1.0.0",
        "artifact_id": "GIEN-RSI-ANCHOR-READINESS-001",
        "lifecycle_status": "design_only",
        "provider_selection": "not_selected",
        "identity_state": "not_configured",
        "deployment_state": "not_deployed",
        "anchor_state": "not_submitted",
        "signing_state": "not_provisioned",
        "trusted_time_state": "not_configured",
        "retention_state": "not_configured",
        "verification_state": "not_run",
        "anchor_receipt": None,
    }
    for field, expected in required_values.items():
        if readiness.get(field) != expected:
            errors.append(f"{field}: design-only fixture must remain {expected!r}")

    if (
        readiness.get("anchor_state") in {"anchored", "verified"}
        and readiness.get("anchor_receipt") is None
    ):
        errors.append(
            "anchor_receipt: an anchored or verified state requires a receipt"
        )

    limitations = readiness.get("limitations")
    if not isinstance(limitations, list):
        errors.append("limitations: expected a list of explicit non-deployment limits")
    else:
        missing = sorted(REQUIRED_ANCHOR_LIMITATIONS.difference(limitations))
        if missing:
            errors.append(
                "limitations: missing required boundaries " + ", ".join(missing)
            )

    return errors


def validate_rsi_package(root: Path) -> list[str]:
    """Validate the package schema, non-executed example, and policy document."""
    root = root.resolve()
    schema_path = root / SCHEMA_RELATIVE
    example_path = root / EXAMPLE_RELATIVE
    policy_path = root / POLICY_RELATIVE
    registry_schema_path = root / REGISTRY_SCHEMA_RELATIVE
    registry_example_path = root / REGISTRY_EXAMPLE_RELATIVE
    errors: list[str] = []

    for artifact in (
        schema_path,
        example_path,
        policy_path,
        registry_schema_path,
        registry_example_path,
        root / ANCHOR_SCHEMA_RELATIVE,
        root / ANCHOR_READINESS_RELATIVE,
    ):
        if not artifact.is_file():
            errors.append(f"{artifact.relative_to(root)}: required artifact is missing")

    if errors:
        return errors

    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{SCHEMA_RELATIVE}: unable to parse JSON: {exc}"]

    try:
        example = json.loads(example_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{EXAMPLE_RELATIVE}: unable to parse JSON: {exc}"]

    errors.extend(
        f"{EXAMPLE_RELATIVE}: {message}"
        for message in validate_experiment_instance(schema, example)
    )

    # The checked-in example is a schema fixture, not evidence of an actual run.
    if _lookup(example, "outcomes.status") != "not_run":
        errors.append(
            f"{EXAMPLE_RELATIVE}: example outcomes.status must remain 'not_run'"
        )
    if _lookup(example, "governance.decision") != "pending":
        errors.append(
            f"{EXAMPLE_RELATIVE}: example governance.decision must remain 'pending'"
        )
    if _lookup(example, "governance.release_status") != "not_approved":
        errors.append(
            f"{EXAMPLE_RELATIVE}: example release_status must remain 'not_approved'"
        )

    try:
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return errors + [f"{POLICY_RELATIVE}: unable to parse YAML: {exc}"]

    errors.extend(
        f"{POLICY_RELATIVE}: {message}" for message in validate_policy_document(policy)
    )

    try:
        plan_config = json.loads(
            (root / PLAN_CONFIG_RELATIVE).read_text(encoding="utf-8")
        )
        plan = build_matched_budget_plan(plan_config)
        if plan.get("execution_status") != "NOT_EXECUTED":
            errors.append(f"{PLAN_CONFIG_RELATIVE}: example must remain plan-only")
    except (OSError, json.JSONDecodeError, PlanValidationError) as exc:
        errors.append(f"{PLAN_CONFIG_RELATIVE}: {exc}")

    try:
        claim_register = json.loads(
            (root / CLAIM_REGISTER_RELATIVE).read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(
            f"{CLAIM_REGISTER_RELATIVE}: unable to parse claim register: {exc}"
        )
    else:
        claim_errors, _statuses = validate_claim_register(
            claim_register, CLAIM_REGISTER_AS_OF
        )
        errors.extend(
            f"{CLAIM_REGISTER_RELATIVE}: {message}" for message in claim_errors
        )
        if isinstance(claim_register, list):
            for index, claim in enumerate(claim_register):
                if (
                    not isinstance(claim, dict)
                    or claim.get("illustrative_only") is not True
                ):
                    errors.append(
                        f"{CLAIM_REGISTER_RELATIVE}[{index}]: fixture must remain illustrative_only"
                    )
    try:
        registry_schema = json.loads(registry_schema_path.read_text(encoding="utf-8"))
        registry_records = json.loads(registry_example_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(
            f"{REGISTRY_EXAMPLE_RELATIVE}: unable to parse registry artifacts: {exc}"
        )
    else:
        if not isinstance(registry_records, list):
            errors.append(
                f"{REGISTRY_EXAMPLE_RELATIVE}: example must be a list of records"
            )
        else:
            for index, record in enumerate(registry_records):
                errors.extend(
                    f"{REGISTRY_EXAMPLE_RELATIVE}[{index}]: {message}"
                    for message in validate_experiment_instance(registry_schema, record)
                )
            errors.extend(
                f"{REGISTRY_EXAMPLE_RELATIVE}: {message}"
                for message in validate_evidence_registry(registry_records)
            )
            first_payload = (
                registry_records[0].get("payload")
                if registry_records and isinstance(registry_records[0], dict)
                else None
            )
            if (
                len(registry_records) != 1
                or not isinstance(first_payload, dict)
                or first_payload.get("registration_status") != "illustrative_only"
            ):
                errors.append(
                    f"{REGISTRY_EXAMPLE_RELATIVE}: fixture must remain illustrative_only"
                )

    try:
        anchor_schema = json.loads(
            (root / ANCHOR_SCHEMA_RELATIVE).read_text(encoding="utf-8")
        )
        anchor_readiness = json.loads(
            (root / ANCHOR_READINESS_RELATIVE).read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(
            f"{ANCHOR_READINESS_RELATIVE}: unable to parse anchor artifacts: {exc}"
        )
    else:
        errors.extend(
            f"{ANCHOR_READINESS_RELATIVE}: {message}"
            for message in validate_experiment_instance(anchor_schema, anchor_readiness)
        )
        errors.extend(
            f"{ANCHOR_READINESS_RELATIVE}: {message}"
            for message in validate_anchor_readiness_document(anchor_readiness)
        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate GIEN-RSI-01 schemas, examples, policy, and evidence registry."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to the parent of scripts/)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a machine-readable validation result",
    )
    args = parser.parse_args(argv)

    errors = validate_rsi_package(args.root)
    result = {
        "artifact": "GIEN-RSI-01",
        "status": "failed" if errors else "passed",
        "errors": errors,
        "runtime_enforcement": "not_assessed",
        "experiment_execution": "not_performed",
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif errors:
        print("[FAIL] GIEN-RSI-01 artifact validation failed.")
        for error in errors:
            print(f"- {error}")
    else:
        print(
            "[PASS] GIEN-RSI-01 schemas, fixtures, policy, registry, and anchor-readiness contract validated."
        )
        print(
            "[INFO] Runtime enforcement was not assessed; no experiment was executed."
        )

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
