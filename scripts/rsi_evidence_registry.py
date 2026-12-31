"""Pure hash-chain builder and verifier for GIEN RSI research evidence."""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from typing import Any

SHA384_RE = re.compile(r"^[0-9a-f]{96}$")
REGISTRY_RE = re.compile(r"^RSI-REGISTRY-[A-Z0-9-]{6,}$")
STUDY_RE = re.compile(r"^RSI-STUDY-[A-Z0-9-]{6,}$")
RECORD_RE = re.compile(r"^RSI-EVIDENCE-[0-9]{6,}$")
BUDGET_FIELDS = {
    "input_tokens",
    "output_tokens",
    "accelerator_seconds",
    "wall_time_seconds",
    "tool_calls",
    "human_minutes",
}
RECORD_TYPES = {
    "study_registration",
    "artifact_lineage",
    "run_accounting",
    "independent_evaluation",
    "deviation",
    "promotion_decision",
}
ACTORS = {
    "study_registration": {"governance_service", "human_release_authority"},
    "artifact_lineage": {"research_agent", "experiment_runner", "governance_service"},
    "run_accounting": {"experiment_runner"},
    "independent_evaluation": {"independent_evaluator"},
    "deviation": {"experiment_runner", "data_steward", "governance_service"},
    "promotion_decision": {"human_release_authority"},
}
ROLES = {
    "research_agent",
    "experiment_runner",
    "independent_evaluator",
    "data_steward",
    "governance_service",
    "human_release_authority",
}
FIELDS = {
    "schema_version",
    "registry_id",
    "sequence",
    "record_id",
    "record_type",
    "created_at",
    "study_id",
    "actor",
    "parent_record_ids",
    "artifacts",
    "payload",
    "payload_sha384",
    "previous_record_sha384",
    "record_sha384",
}
PAYLOAD_FIELDS = {
    "study_registration": {
        "plan_id",
        "plan_digest_sha384",
        "registration_status",
    },
    "artifact_lineage": {"lineage_event", "change_summary"},
    "run_accounting": {"planned_budget", "actual_usage", "deviation_reasons"},
    "independent_evaluation": {
        "evaluator_id",
        "evaluator_sha384",
        "confirmatory_dataset_ref",
        "outcome",
        "safety_review",
        "blind_evaluation",
        "report_sha384",
    },
    "deviation": {"category", "severity", "description", "disposition"},
    "promotion_decision": {
        "decision",
        "rationale",
        "production_release_authorized",
    },
}


class EvidenceRegistryValidationError(ValueError):
    """Raised when an evidence record cannot be safely constructed."""


def canonical_sha384(value: Any) -> str:
    """Return SHA-384 over deterministic canonical JSON."""
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EvidenceRegistryValidationError(
            f"value is not canonical JSON: {exc}"
        ) from exc
    return hashlib.sha384(encoded).hexdigest()


def _choice(value: Any, choices: set[str]) -> bool:
    return isinstance(value, str) and value in choices


def _text(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{path} must be a non-empty string")


def _digest(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not SHA384_RE.fullmatch(value):
        errors.append(f"{path} must be a lowercase 96-character SHA-384 digest")


def _budget(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, dict):
        errors.append(f"{path} must be an object")
        return
    missing = sorted(BUDGET_FIELDS.difference(value))
    extra = sorted(set(value).difference(BUDGET_FIELDS))
    if missing:
        errors.append(f"{path} is missing resource fields: {', '.join(missing)}")
    if extra:
        errors.append(
            f"{path} contains unsupported resource fields: {', '.join(extra)}"
        )
    for key in sorted(BUDGET_FIELDS.intersection(value)):
        item = value[key]
        try:
            finite = math.isfinite(float(item))
        except (TypeError, ValueError, OverflowError):
            finite = False
        if (
            isinstance(item, bool)
            or not isinstance(item, (int, float))
            or not finite
            or item < 0
        ):
            errors.append(f"{path}.{key} must be a finite non-negative number")


def _validate_payload(record_type: Any, payload: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["payload must be an object"]
    for field in sorted(PAYLOAD_FIELDS.get(record_type, set()).difference(payload)):
        errors.append(f"payload.{field} is required")

    if record_type == "study_registration":
        _text(payload.get("plan_id"), "payload.plan_id", errors)
        _digest(payload.get("plan_digest_sha384"), "payload.plan_digest_sha384", errors)
        if not _choice(
            payload.get("registration_status"), {"registered", "illustrative_only"}
        ):
            errors.append(
                "payload.registration_status must be registered or illustrative_only"
            )
    elif record_type == "artifact_lineage":
        if not _choice(
            payload.get("lineage_event"),
            {
                "candidate_created",
                "candidate_derived",
                "artifact_superseded",
                "artifact_rejected",
            },
        ):
            errors.append("payload.lineage_event is not supported")
        _text(payload.get("change_summary"), "payload.change_summary", errors)
    elif record_type == "run_accounting":
        _budget(payload.get("planned_budget"), "payload.planned_budget", errors)
        _budget(payload.get("actual_usage"), "payload.actual_usage", errors)
        reasons = payload.get("deviation_reasons")
        if not isinstance(reasons, list) or any(
            not isinstance(item, str) or not item.strip() for item in reasons
        ):
            errors.append(
                "payload.deviation_reasons must be a list of non-empty strings"
            )
    elif record_type == "independent_evaluation":
        _text(payload.get("evaluator_id"), "payload.evaluator_id", errors)
        _digest(payload.get("evaluator_sha384"), "payload.evaluator_sha384", errors)
        _text(
            payload.get("confirmatory_dataset_ref"),
            "payload.confirmatory_dataset_ref",
            errors,
        )
        if not _choice(
            payload.get("outcome"),
            {
                "not_performed",
                "positive",
                "negative",
                "inconclusive",
                "invalid",
            },
        ):
            errors.append("payload.outcome is not supported")
        if not _choice(
            payload.get("safety_review"), {"not_assessed", "pending", "pass", "fail"}
        ):
            errors.append("payload.safety_review is not supported")
        if not isinstance(payload.get("blind_evaluation"), bool):
            errors.append("payload.blind_evaluation must be a boolean")
        _digest(payload.get("report_sha384"), "payload.report_sha384", errors)
    elif record_type == "deviation":
        _text(payload.get("category"), "payload.category", errors)
        if not _choice(payload.get("severity"), {"low", "medium", "high", "critical"}):
            errors.append("payload.severity is not supported")
        _text(payload.get("description"), "payload.description", errors)
        if not _choice(
            payload.get("disposition"),
            {"open", "contained", "remediated", "unresolved"},
        ):
            errors.append("payload.disposition is not supported")
    elif record_type == "promotion_decision":
        if not _choice(
            payload.get("decision"),
            {"accept_bounded_research", "hold", "reject", "quarantine"},
        ):
            errors.append("payload.decision is not supported")
        _text(payload.get("rationale"), "payload.rationale", errors)
        if payload.get("production_release_authorized") is not False:
            errors.append(
                "production release cannot be authorized by an evidence record"
            )
    else:
        errors.append("record_type is not supported")
    return errors


def _validate_record(record: Any, verify_digest: bool = True) -> list[str]:
    if not isinstance(record, dict):
        return ["record must be an object"]
    required = FIELDS if verify_digest else FIELDS - {"record_sha384"}
    missing = sorted(required.difference(record))
    extra = sorted(set(record).difference(FIELDS))
    errors: list[str] = []
    if missing:
        errors.append(f"record is missing fields: {', '.join(missing)}")
    if extra:
        errors.append(f"record contains unsupported fields: {', '.join(extra)}")
    if missing:
        return errors

    if record["schema_version"] != "1.0.0":
        errors.append("schema_version must equal 1.0.0")
    if not isinstance(record["registry_id"], str) or not REGISTRY_RE.fullmatch(
        record["registry_id"]
    ):
        errors.append("registry_id has an invalid format")
    if not isinstance(record["study_id"], str) or not STUDY_RE.fullmatch(
        record["study_id"]
    ):
        errors.append("study_id has an invalid format")
    seq = record["sequence"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        errors.append("sequence must be a positive integer")
    if not isinstance(record["record_id"], str) or not RECORD_RE.fullmatch(
        record["record_id"]
    ):
        errors.append("record_id has an invalid format")
    record_type = record["record_type"]
    if not _choice(record_type, RECORD_TYPES):
        errors.append("record_type is not supported")

    created = record["created_at"]
    try:
        parsed = (
            datetime.fromisoformat(created.replace("Z", "+00:00"))
            if isinstance(created, str)
            else None
        )
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None or parsed.utcoffset() is None:
        errors.append("created_at must be an ISO 8601 timestamp with timezone")

    actor = record["actor"]
    if not isinstance(actor, dict):
        errors.append("actor must be an object")
    else:
        if set(actor) != {"principal_id", "role"}:
            errors.append("actor must contain only principal_id and role")
        _text(actor.get("principal_id"), "actor.principal_id", errors)
        role = actor.get("role")
        if not _choice(role, ROLES):
            errors.append("actor.role is not supported")
        elif _choice(record_type, RECORD_TYPES) and role not in ACTORS[record_type]:
            errors.append(f"actor role {role!r} is not permitted for {record_type}")

    parents = record["parent_record_ids"]
    if not isinstance(parents, list) or any(
        not isinstance(item, str) or not item.strip() for item in parents
    ):
        errors.append("parent_record_ids must be a list of non-empty identifiers")
    elif len(set(parents)) != len(parents):
        errors.append("parent_record_ids must be unique")

    artifacts = record["artifacts"]
    if not isinstance(artifacts, list):
        errors.append("artifacts must be a list")
    else:
        seen: set[tuple[str, str]] = set()
        for index, artifact in enumerate(artifacts):
            path = f"artifacts[{index}]"
            if not isinstance(artifact, dict) or set(artifact) != {
                "artifact_id",
                "sha384",
                "relationship",
            }:
                errors.append(
                    f"{path} must contain artifact_id, sha384, and relationship"
                )
                continue
            artifact_id = artifact.get("artifact_id")
            relation = artifact.get("relationship")
            _text(artifact_id, f"{path}.artifact_id", errors)
            _digest(artifact.get("sha384"), f"{path}.sha384", errors)
            if not _choice(
                relation,
                {
                    "study_plan",
                    "parent",
                    "candidate",
                    "base_model",
                    "evaluator",
                    "dataset",
                    "report",
                    "environment",
                    "other",
                },
            ):
                errors.append(f"{path}.relationship is not supported")
            if isinstance(artifact_id, str) and isinstance(relation, str):
                key = (artifact_id, relation)
                if key in seen:
                    errors.append(f"{path} duplicates an artifact relationship")
                seen.add(key)

    errors.extend(_validate_payload(record_type, record["payload"]))
    _digest(record["payload_sha384"], "payload_sha384", errors)
    if isinstance(record["payload"], dict):
        try:
            expected_payload = canonical_sha384(record["payload"])
        except EvidenceRegistryValidationError as exc:
            errors.append(str(exc))
        else:
            if record["payload_sha384"] != expected_payload:
                errors.append("payload digest mismatch")

    previous = record["previous_record_sha384"]
    if previous is not None:
        _digest(previous, "previous_record_sha384", errors)

    if verify_digest:
        _digest(record["record_sha384"], "record_sha384", errors)
        try:
            body = {
                key: value for key, value in record.items() if key != "record_sha384"
            }
            expected_record = canonical_sha384(body)
        except EvidenceRegistryValidationError as exc:
            errors.append(str(exc))
        else:
            if record["record_sha384"] != expected_record:
                errors.append("record digest mismatch")
    return errors


def build_evidence_record(
    *,
    registry_id: str,
    sequence: int,
    record_id: str,
    record_type: str,
    created_at: str,
    study_id: str,
    actor: dict[str, str],
    payload: dict[str, Any],
    parent_record_ids: list[str] | None = None,
    artifacts: list[dict[str, str]] | None = None,
    previous_record_sha384: str | None = None,
) -> dict[str, Any]:
    """Build one deterministic record without storage or release side effects."""
    record: dict[str, Any] = {
        "schema_version": "1.0.0",
        "registry_id": registry_id,
        "sequence": sequence,
        "record_id": record_id,
        "record_type": record_type,
        "created_at": created_at,
        "study_id": study_id,
        "actor": dict(actor),
        "parent_record_ids": list(parent_record_ids or []),
        "artifacts": [dict(item) for item in (artifacts or [])],
        "payload": dict(payload),
        "payload_sha384": canonical_sha384(payload),
        "previous_record_sha384": previous_record_sha384,
    }
    errors = _validate_record(record, verify_digest=False)
    if errors:
        raise EvidenceRegistryValidationError("; ".join(errors))
    record["record_sha384"] = canonical_sha384(record)
    return record


def validate_evidence_registry(records: Any) -> list[str]:
    """Verify record structure, actor boundaries, lineage, and the digest chain."""
    if not isinstance(records, list):
        return ["registry must be a list of records"]

    errors: list[str] = []
    seen_ids: set[str] = set()
    evaluations: dict[str, dict[str, Any]] = {}
    registry_id: str | None = None
    study_id: str | None = None
    previous_digest: str | None = None

    for index, record in enumerate(records):
        prefix = f"records[{index}]"
        if not isinstance(record, dict):
            errors.append(f"{prefix}: record must be an object")
            continue

        record_id = record.get("record_id")
        if isinstance(record_id, str) and record_id in seen_ids:
            errors.append(f"{prefix}: duplicate record_id {record_id!r}")

        if index == 0:
            registry_id = (
                record.get("registry_id")
                if isinstance(record.get("registry_id"), str)
                else None
            )
            study_id = (
                record.get("study_id")
                if isinstance(record.get("study_id"), str)
                else None
            )
            if record.get("previous_record_sha384") is not None:
                errors.append(
                    f"{prefix}: first record must not have a previous record digest"
                )
        else:
            if record.get("registry_id") != registry_id:
                errors.append(f"{prefix}: registry_id changed within the chain")
            if record.get("study_id") != study_id:
                errors.append(f"{prefix}: study_id changed within the chain")
            if record.get("previous_record_sha384") != previous_digest:
                errors.append(f"{prefix}: previous record digest mismatch")

        expected_sequence = index + 1
        if record.get("sequence") != expected_sequence:
            errors.append(f"{prefix}: sequence must be {expected_sequence}")

        parents = record.get("parent_record_ids")
        if isinstance(parents, list):
            missing_parents = [
                item
                for item in parents
                if not isinstance(item, str) or item not in seen_ids
            ]
            if missing_parents:
                errors.append(
                    f"{prefix}: parent record reference(s) must refer to an earlier record: "
                    + ", ".join(str(item) for item in missing_parents)
                )
        else:
            errors.append(f"{prefix}: parent_record_ids must be a list")

        record_errors = _validate_record(record)
        errors.extend(f"{prefix}: {message}" for message in record_errors)

        if (
            record.get("record_type") == "independent_evaluation"
            and isinstance(record_id, str)
            and isinstance(record.get("payload"), dict)
        ):
            evaluations[record_id] = record["payload"]

        if (
            record.get("record_type") == "promotion_decision"
            and isinstance(record.get("payload"), dict)
            and record["payload"].get("decision") == "accept_bounded_research"
        ):
            parent_ids = record.get("parent_record_ids", [])
            qualifying = [
                evaluations[parent_id]
                for parent_id in parent_ids
                if isinstance(parent_id, str)
                and parent_id in evaluations
                and evaluations[parent_id].get("outcome") == "positive"
                and evaluations[parent_id].get("safety_review") == "pass"
            ]
            if not qualifying:
                errors.append(
                    f"{prefix}: accept_bounded_research requires a positive independent evaluation "
                    "with a passing safety review"
                )

        if isinstance(record_id, str):
            seen_ids.add(record_id)
        digest = record.get("record_sha384")
        previous_digest = digest if isinstance(digest, str) else None

    return errors
