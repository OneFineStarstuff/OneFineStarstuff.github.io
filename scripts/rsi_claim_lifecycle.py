"""Claim-lifecycle checks for the GIEN RSI assurance claim register (fictional).

The RSI Assurance Specification (Draft v0.2, section 7) requires every assurance
claim to carry an expiry date, a lapse condition and a status, and forbids
lapsed, withdrawn or superseded claims from being presented as active assurance.

This module is a pure validator: it does not run experiments, enforce runtime
permissions, revoke anything by itself, or certify safety. It reads a claim
register (a list of claim objects) and an ``as_of`` timestamp and returns:

* structural and rule errors (list of strings), and
* the effective status of each claim at ``as_of`` (active, lapsed, withdrawn,
  superseded, scheduled), so a gate or report can refuse to cite stale claims.

Time is injected by the caller; no wall clock is read here.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

CLAIM_CLASSES = {"A1", "A2", "A3"}
READINESS_LEVELS = {"E0", "E1", "E2", "E3", "E4"}
# Section 4 read per claim: the highest readiness level a single claim of each
# class can carry. A1 (self-attestation) is context only (E0); A2 (automated
# test evidence) supports E1; only A3 (independent assurance) can carry E2-E4.
MAX_LEVEL_BY_CLASS = {"A1": "E0", "A2": "E1", "A3": "E4"}
LEVEL_ORDER = {level: rank for rank, level in enumerate(["E0", "E1", "E2", "E3", "E4"])}
# Roles that may act as the independent assurer for A3 claims.
INDEPENDENT_ROLES = {"independent_evaluator", "external_assessor"}
DECLARED_STATUSES = {"active", "lapsed", "withdrawn", "superseded"}
ROLES = {
    "research_agent",
    "experiment_runner",
    "independent_evaluator",
    "data_steward",
    "governance_service",
    "human_release_authority",
    "system_owner",
    "external_assessor",
}
REQUIRED_FIELDS = {
    "claim_id",
    "statement",
    "claim_class",
    "readiness_level",
    "owner_role",
    "reviewer_role",
    "approver_role",
    "issued_at",
    "expires_at",
    "lapse_condition",
    "status",
    "scope",
    "illustrative_only",
}


class ClaimLifecycleError(ValueError):
    """Raised for malformed inputs the caller must fix before evaluation."""


def _parse_ts(value: Any, path: str) -> datetime:
    if not isinstance(value, str):
        raise ClaimLifecycleError(f"{path} must be an ISO 8601 timestamp string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ClaimLifecycleError(f"{path} is not ISO 8601: {exc}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ClaimLifecycleError(f"{path} must carry a timezone")
    return parsed.astimezone(timezone.utc)


def effective_status(claim: dict[str, Any], as_of: datetime) -> str:
    """Return the status a claim has at ``as_of`` (declared status wins if terminal).

    A claim declared active past its expiry is reported as lapsed: expiry is a
    clock event, not a data-entry event.
    """
    declared = claim.get("status")
    if declared in {"withdrawn", "superseded", "lapsed"}:
        return declared
    issued = _parse_ts(claim.get("issued_at"), "issued_at")
    expires = _parse_ts(claim.get("expires_at"), "expires_at")
    if as_of < issued:
        return "scheduled"
    if as_of >= expires:
        return "lapsed"
    return "active"


def validate_claim_register(
    claims: Any, as_of: str | datetime
) -> tuple[list[str], dict[str, str]]:
    """Validate a claim register and return ``(errors, status_by_claim_id)``."""
    if not isinstance(claims, list):
        return ["claim register must be a list of claim objects"], {}
    as_of_dt = as_of if isinstance(as_of, datetime) else _parse_ts(as_of, "as_of")
    if as_of_dt.tzinfo is None:
        raise ClaimLifecycleError("as_of must be timezone-aware")
    as_of_dt = as_of_dt.astimezone(timezone.utc)

    errors: list[str] = []
    statuses: dict[str, str] = {}
    seen_ids: set[str] = set()

    # First pass: ids, so supersession references can be checked in any order.
    for index, claim in enumerate(claims):
        if not isinstance(claim, dict):
            errors.append(f"claims[{index}] must be an object")
            continue
        claim_id = claim.get("claim_id")
        if not isinstance(claim_id, str) or not claim_id.strip():
            errors.append(f"claims[{index}].claim_id must be a non-empty string")
        elif claim_id in seen_ids:
            errors.append(f"claims[{index}]: duplicate claim_id {claim_id!r}")
        else:
            seen_ids.add(claim_id)

    for index, claim in enumerate(claims):
        prefix = f"claims[{index}]"
        if not isinstance(claim, dict):
            continue
        missing = sorted(REQUIRED_FIELDS.difference(claim))
        if missing:
            errors.append(f"{prefix} is missing fields: {', '.join(missing)}")
            continue
        claim_id = claim["claim_id"]
        claim_class = claim["claim_class"]
        level = claim["readiness_level"]
        if claim_class not in CLAIM_CLASSES:
            errors.append(
                f"{prefix}.claim_class must be one of {sorted(CLAIM_CLASSES)}"
            )
        if level not in READINESS_LEVELS:
            errors.append(
                f"{prefix}.readiness_level must be one of {sorted(READINESS_LEVELS)}"
            )
        if claim_class in MAX_LEVEL_BY_CLASS and level in LEVEL_ORDER:
            ceiling = MAX_LEVEL_BY_CLASS[claim_class]
            if LEVEL_ORDER[level] > LEVEL_ORDER[ceiling]:
                errors.append(
                    f"{prefix}: class {claim_class} cannot support readiness level {level}"
                    f" (maximum {ceiling}); E2-E4 require A3 independent assurance"
                )
        for role_field in ("owner_role", "reviewer_role", "approver_role"):
            role = claim[role_field]
            if role not in ROLES:
                errors.append(f"{prefix}.{role_field} is not a recognised role")
        # Independence: the proposer cannot review or approve their own claim.
        if claim["owner_role"] == claim["reviewer_role"]:
            errors.append(f"{prefix}: reviewer_role must differ from owner_role")
        if claim["owner_role"] == claim["approver_role"]:
            errors.append(f"{prefix}: approver_role must differ from owner_role")
        if claim_class == "A3":
            if claim["owner_role"] in INDEPENDENT_ROLES:
                errors.append(
                    f"{prefix}: the proposer of an A3 claim cannot be an independent assurer"
                )
            if claim["approver_role"] not in INDEPENDENT_ROLES | {
                "human_release_authority"
            }:
                errors.append(f"{prefix}: A3 claims need an independent approver role")
        if not isinstance(claim["statement"], str) or not claim["statement"].strip():
            errors.append(f"{prefix}.statement must be a non-empty string")
        if not isinstance(claim["scope"], str) or not claim["scope"].strip():
            errors.append(f"{prefix}.scope must be a non-empty string")
        if (
            not isinstance(claim["lapse_condition"], str)
            or not claim["lapse_condition"].strip()
        ):
            errors.append(f"{prefix}.lapse_condition must be a non-empty string")
        if not isinstance(claim["illustrative_only"], bool):
            errors.append(f"{prefix}.illustrative_only must be a boolean")
        status = claim["status"]
        if status not in DECLARED_STATUSES:
            errors.append(f"{prefix}.status must be one of {sorted(DECLARED_STATUSES)}")
        try:
            issued = _parse_ts(claim["issued_at"], f"{prefix}.issued_at")
            expires = _parse_ts(claim["expires_at"], f"{prefix}.expires_at")
        except ClaimLifecycleError as exc:
            errors.append(str(exc))
            continue
        if expires <= issued:
            errors.append(f"{prefix}.expires_at must be after issued_at")
        if status in {"withdrawn", "superseded"}:
            if (
                not isinstance(claim.get("status_reason"), str)
                or not claim["status_reason"].strip()
            ):
                errors.append(
                    f"{prefix}: status {status!r} requires a non-empty status_reason"
                )
            try:
                _parse_ts(claim.get("status_changed_at"), f"{prefix}.status_changed_at")
            except ClaimLifecycleError as exc:
                errors.append(str(exc))
        if status == "superseded":
            successor = claim.get("superseded_by")
            if not isinstance(successor, str) or successor not in seen_ids:
                errors.append(
                    f"{prefix}: superseded_by must name another claim in the register"
                )
            elif successor == claim_id:
                errors.append(f"{prefix}: a claim cannot supersede itself")
        effective = effective_status(claim, as_of_dt)
        if status == "active" and effective == "lapsed":
            errors.append(
                f"{prefix}: declared active but expires_at {claim['expires_at']} is not after as_of"
            )
        if isinstance(claim_id, str) and claim_id:
            statuses[claim_id] = effective

    # Supersession chains must not cycle.
    by_id = {
        c["claim_id"]: c
        for c in claims
        if isinstance(c, dict) and isinstance(c.get("claim_id"), str)
    }
    for claim_id in by_id:
        seen: set[str] = set()
        cursor: str | None = claim_id
        while cursor is not None and cursor in by_id:
            if cursor in seen:
                errors.append(f"claims: supersession cycle through {claim_id!r}")
                break
            seen.add(cursor)
            successor = by_id[cursor].get("superseded_by")
            cursor = successor if isinstance(successor, str) else None
    return errors, statuses


def citable_claim_ids(statuses: dict[str, str]) -> list[str]:
    """Return the claim ids a gate may cite as active assurance at ``as_of``."""
    return sorted(cid for cid, status in statuses.items() if status == "active")
