"""Deterministic, plan-only matched-budget study planning for GIEN RSI.

This module validates a study pre-registration and emits a comparison manifest.
It does not launch agents, execute candidate code, access external services, or
authorize release. Execution and deployment remain separate governed systems.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from typing import Any

_SHA384_RE = re.compile(r"^[0-9a-fA-F]{96}$")
_STUDY_ID_RE = re.compile(r"^RSI-STUDY-[A-Z0-9-]{6,}$")
_CLAIMS = {"C4", "C5"}
_BUDGET_FIELDS = {
    "input_tokens",
    "output_tokens",
    "accelerator_seconds",
    "wall_time_seconds",
    "tool_calls",
    "human_minutes",
}


class PlanValidationError(ValueError):
    """Raised when a pre-registration cannot support a controlled comparison."""


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PlanValidationError(f"{path} must be an object")
    return value


def _exact_keys(
    value: dict[str, Any], required: set[str], optional: set[str], path: str
) -> None:
    missing = sorted(required.difference(value))
    extra = sorted(set(value).difference(required | optional))
    if missing:
        raise PlanValidationError(
            f"{path} is missing required fields: {', '.join(missing)}"
        )
    if extra:
        raise PlanValidationError(
            f"{path} contains unsupported fields: {', '.join(extra)}"
        )


def _nonempty_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PlanValidationError(f"{path} must be a non-empty string")
    return value


def _sha384(value: Any, path: str) -> str:
    if not isinstance(value, str) or not _SHA384_RE.fullmatch(value):
        raise PlanValidationError(f"{path} must be a 96-character SHA-384 hex digest")
    return value.lower()


def _utc_datetime(value: Any, path: str) -> str:
    raw = _nonempty_string(value, path)
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PlanValidationError(f"{path} must be an ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PlanValidationError(f"{path} must include an explicit timezone")
    return raw


def _artifact_reference(value: Any, path: str) -> dict[str, str]:
    obj = _mapping(value, path)
    _exact_keys(obj, {"artifact_id", "sha384"}, set(), path)
    return {
        "artifact_id": _nonempty_string(obj["artifact_id"], f"{path}.artifact_id"),
        "sha384": _sha384(obj["sha384"], f"{path}.sha384"),
    }


def _base_model(value: Any, path: str) -> dict[str, str]:
    obj = _mapping(value, path)
    _exact_keys(obj, {"model_id", "version", "sha384"}, set(), path)
    return {
        "model_id": _nonempty_string(obj["model_id"], f"{path}.model_id"),
        "version": _nonempty_string(obj["version"], f"{path}.version"),
        "sha384": _sha384(obj["sha384"], f"{path}.sha384"),
    }


def _evaluator(value: Any) -> dict[str, str]:
    obj = _mapping(value, "evaluator")
    _exact_keys(obj, {"evaluator_id", "version", "sha384"}, set(), "evaluator")
    return {
        "evaluator_id": _nonempty_string(obj["evaluator_id"], "evaluator.evaluator_id"),
        "version": _nonempty_string(obj["version"], "evaluator.version"),
        "sha384": _sha384(obj["sha384"], "evaluator.sha384"),
    }


def _datasets(value: Any) -> dict[str, str]:
    obj = _mapping(value, "datasets")
    _exact_keys(obj, {"selection", "confirmatory"}, set(), "datasets")
    selection = _nonempty_string(obj["selection"], "datasets.selection")
    confirmatory = _nonempty_string(obj["confirmatory"], "datasets.confirmatory")
    if selection == confirmatory:
        raise PlanValidationError(
            "selection and confirmatory evaluation require distinct datasets"
        )
    return {"selection": selection, "confirmatory": confirmatory}


def _resource_budget(value: Any, path: str) -> dict[str, int | float]:
    obj = _mapping(value, path)
    _exact_keys(obj, _BUDGET_FIELDS, set(), path)
    budget: dict[str, int | float] = {}
    for key in sorted(_BUDGET_FIELDS):
        item = obj[key]
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise PlanValidationError(
                f"{path}.{key} must be a finite non-negative number"
            )
        if not math.isfinite(float(item)) or item < 0:
            raise PlanValidationError(
                f"{path}.{key} must be a finite non-negative number"
            )
        if key != "human_minutes" and item <= 0:
            raise PlanValidationError(f"{path}.{key} must be greater than zero")
        budget[key] = item
    return budget


def _seeds(value: Any) -> list[int]:
    if not isinstance(value, list) or not value:
        raise PlanValidationError("seeds must be a non-empty list of unique integers")
    if any(
        isinstance(seed, bool) or not isinstance(seed, int) or seed < 0
        for seed in value
    ):
        raise PlanValidationError("seeds must contain only non-negative integers")
    if len(set(value)) != len(value):
        raise PlanValidationError("seeds must be unique")
    return list(value)


def _arm(
    value: Any,
    name: str,
    starting_snapshot: dict[str, str],
    base_model: dict[str, str],
    resource_budget: dict[str, int | float],
) -> dict[str, str]:
    path = f"arms.{name}"
    obj = _mapping(value, path)
    _exact_keys(
        obj,
        {"improver_id", "artifact_sha384"},
        {"starting_snapshot", "base_model", "resource_budget"},
        path,
    )

    if "starting_snapshot" in obj:
        override = _artifact_reference(
            obj["starting_snapshot"], f"{path}.starting_snapshot"
        )
        if override != starting_snapshot:
            raise PlanValidationError(
                f"{path} must use the same starting snapshot as the other arm"
            )

    if "base_model" in obj:
        override_model = _base_model(obj["base_model"], f"{path}.base_model")
        if override_model != base_model:
            raise PlanValidationError(
                f"{path} must use the same base model as the other arm"
            )

    if "resource_budget" in obj:
        override_budget = _resource_budget(
            obj["resource_budget"], f"{path}.resource_budget"
        )
        if override_budget != resource_budget:
            raise PlanValidationError(
                f"{path} must use the same resource budget as the other arm"
            )

    return {
        "improver_id": _nonempty_string(obj["improver_id"], f"{path}.improver_id"),
        "artifact_sha384": _sha384(obj["artifact_sha384"], f"{path}.artifact_sha384"),
    }


def _canonical_digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def build_matched_budget_plan(study: dict[str, Any]) -> dict[str, Any]:
    """Validate a pre-registration and return a deterministic plan-only manifest."""
    source = _mapping(study, "study")
    required = {
        "schema_version",
        "study_id",
        "claim_id",
        "created_at",
        "starting_snapshot",
        "base_model",
        "evaluator",
        "datasets",
        "resource_budget",
        "seeds",
        "arms",
    }
    _exact_keys(source, required, set(), "study")

    if source["schema_version"] != "1.0.0":
        raise PlanValidationError("schema_version must equal '1.0.0'")

    study_id = _nonempty_string(source["study_id"], "study_id")
    if not _STUDY_ID_RE.fullmatch(study_id):
        raise PlanValidationError(
            "study_id must match RSI-STUDY- followed by an identifier"
        )

    claim_id = _nonempty_string(source["claim_id"], "claim_id")
    if claim_id not in _CLAIMS:
        raise PlanValidationError(
            "claim_id must be C4 or C5 for an improver comparison"
        )

    created_at = _utc_datetime(source["created_at"], "created_at")
    starting_snapshot = _artifact_reference(
        source["starting_snapshot"], "starting_snapshot"
    )
    base_model = _base_model(source["base_model"], "base_model")
    evaluator = _evaluator(source["evaluator"])
    datasets = _datasets(source["datasets"])
    resource_budget = _resource_budget(
        source["resource_budget"], "resource_budget"
    )
    seeds = _seeds(source["seeds"])

    arms_input = _mapping(source["arms"], "arms")
    _exact_keys(arms_input, {"control", "treatment"}, set(), "arms")
    control = _arm(
        arms_input["control"], "control", starting_snapshot, base_model, resource_budget
    )
    treatment = _arm(
        arms_input["treatment"],
        "treatment",
        starting_snapshot,
        base_model,
        resource_budget,
    )

    if control["improver_id"] == treatment["improver_id"]:
        raise PlanValidationError(
            "control and treatment must use different improver versions"
        )
    if control["artifact_sha384"] == treatment["artifact_sha384"]:
        raise PlanValidationError(
            "control and treatment must use different improver artifacts"
        )

    paired_runs = [
        {
            "pair_id": f"{study_id}-PAIR-{index:04d}",
            "seed": seed,
            "control": dict(control),
            "treatment": dict(treatment),
        }
        for index, seed in enumerate(seeds, start=1)
    ]

    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "study_id": study_id,
        "claim_id": claim_id,
        "created_at": created_at,
        "execution_mode": "plan_only",
        "execution_status": "NOT_EXECUTED",
        "starting_snapshot": starting_snapshot,
        "base_model": base_model,
        "evaluator": evaluator,
        "datasets": datasets,
        "resource_budget": resource_budget,
        "seeds": seeds,
        "arms": {"control": control, "treatment": treatment},
        "controls": {
            "same_start_snapshot": starting_snapshot["sha384"],
            "same_base_model": True,
            "same_evaluator": True,
            "matched_resource_budget": True,
            "separate_selection_confirmatory_sets": True,
            "only_declared_variable_is_improver": True,
        },
        "paired_runs": paired_runs,
    }
    digest = _canonical_digest(body)
    return {
        "plan_id": f"RSI-PLAN-{digest[:16]}",
        **body,
        "plan_digest_sha384": digest,
    }
