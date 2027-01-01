"""Claim-lifecycle checks for the GIEN RSI assurance claim register (fictional).

The RSI Assurance Specification (Draft v0.2, section 7) requires every assurance
claim to carry an expiry date, a lapse condition and a status, and forbids
lapsed, withdrawn or superseded claims from being presented as active assurance.

This module is a pure validator: it does not run experiments, enforce runtime
permissions, revoke anything by itself, or certify safety. It reads a claim
register (a list of claim objects) and an ``as_of`` timestamp and returns:

* structural and rule errors (list of strings), and
* the effective status of each claim at ``as_of`` (active, lapsed, withdrawn,
  superseded, scheduled, ``invalid`` for an unrecognised declared status, or
  ``rejected`` when the claim failed a validation rule), so a gate or report
  can refuse to cite stale or malformed claims.

Illustrative-only claims are never citable: ``citable_claim_ids`` requires an
explicit ``illustrative_only: false``.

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
TERMINAL_STATUSES = {"withdrawn", "superseded", "lapsed"}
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


def _is_member(value: Any, allowed: set[str]) -> bool:
    """Membership test that never raises on unhashable JSON values."""
    return isinstance(value, str) and value in allowed


def effective_status(claim: dict[str, Any], as_of: datetime) -> str:
    """Return the status a claim has at ``as_of``.

    * An unrecognised declared status yields ``invalid`` (never citable).
    * A terminal status (withdrawn, superseded, lapsed) applies from its
      ``status_changed_at`` onwards; before that timestamp the claim is
      evaluated by the clock, so a historical ``as_of`` sees it as it was.
    * Expiry is a clock event: a claim declared active past ``expires_at`` is
      reported as lapsed even if nobody edited the register.
    """
    declared = claim.get("status")
    if not _is_member(declared, DECLARED_STATUSES):
        return "invalid"
    if declared in TERMINAL_STATUSES:
        changed: datetime | None = None
        changed_raw = claim.get("status_changed_at")
        if isinstance(changed_raw, str):
            try:
                changed = _parse_ts(changed_raw, "status_changed_at")
            except ClaimLifecycleError:
                changed = None
        if changed is None or as_of >= changed:
            return str(declared)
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
    duplicate_ids: set[str] = set()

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
            duplicate_ids.add(claim_id)
        else:
            seen_ids.add(claim_id)

    for index, claim in enumerate(claims):
        prefix = f"claims[{index}]"
        if not isinstance(claim, dict):
            continue
        errors_before = len(errors)
        missing = sorted(REQUIRED_FIELDS.difference(claim))
        if missing:
            errors.append(f"{prefix} is missing fields: {', '.join(missing)}")
            continue
        claim_id = claim["claim_id"]
        claim_class = claim["claim_class"]
        level = claim["readiness_level"]
        if not _is_member(claim_class, CLAIM_CLASSES):
            errors.append(
                f"{prefix}.claim_class must be one of {sorted(CLAIM_CLASSES)}"
            )
        if not _is_member(level, READINESS_LEVELS):
            errors.append(
                f"{prefix}.readiness_level must be one of {sorted(READINESS_LEVELS)}"
            )
        if _is_member(claim_class, CLAIM_CLASSES) and _is_member(
            level, READINESS_LEVELS
        ):
            ceiling = MAX_LEVEL_BY_CLASS[claim_class]
            if LEVEL_ORDER[level] > LEVEL_ORDER[ceiling]:
                errors.append(
                    f"{prefix}: class {claim_class} cannot support readiness level {level}"
                    f" (maximum {ceiling}); E2-E4 require A3 independent assurance"
                )
        for role_field in ("owner_role", "reviewer_role", "approver_role"):
            if not _is_member(claim[role_field], ROLES):
                errors.append(f"{prefix}.{role_field} is not a recognised role")
        # Independence: the proposer cannot review or approve their own claim.
        if claim["owner_role"] == claim["reviewer_role"]:
            errors.append(f"{prefix}: reviewer_role must differ from owner_role")
        if claim["owner_role"] == claim["approver_role"]:
            errors.append(f"{prefix}: approver_role must differ from owner_role")
        if claim_class == "A3":
            if _is_member(claim["owner_role"], INDEPENDENT_ROLES):
                errors.append(
                    f"{prefix}: the proposer of an A3 claim cannot be an independent assurer"
                )
            if not _is_member(claim["reviewer_role"], INDEPENDENT_ROLES):
                errors.append(
                    f"{prefix}: A3 claims need an independent reviewer role"
                    f" ({', '.join(sorted(INDEPENDENT_ROLES))})"
                )
            if not _is_member(
                claim["approver_role"], INDEPENDENT_ROLES | {"human_release_authority"}
            ):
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
        if not _is_member(status, DECLARED_STATUSES):
            errors.append(f"{prefix}.status must be one of {sorted(DECLARED_STATUSES)}")
            status = "invalid"
        try:
            issued = _parse_ts(claim["issued_at"], f"{prefix}.issued_at")
            expires = _parse_ts(claim["expires_at"], f"{prefix}.expires_at")
        except ClaimLifecycleError as exc:
            errors.append(str(exc))
            continue
        if expires <= issued:
            errors.append(f"{prefix}.expires_at must be after issued_at")
        if status in {"withdrawn", "superseded"}:  # validated above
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
        # Fail closed: a claim that failed any rule above, or whose id is
        # duplicated in the register, is never citable even when its dates
        # would otherwise make it look active.
        if effective == "active" and (
            len(errors) > errors_before or claim_id in duplicate_ids
        ):
            effective = "rejected"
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


def citable_claim_ids(claims: Any, statuses: dict[str, str]) -> list[str]:
    """Return the claim ids a gate may cite as active assurance at ``as_of``.

    A claim is citable only when its effective status is ``active`` and it is
    explicitly not illustrative (``illustrative_only`` must be ``False``).
    Lapsed, withdrawn, superseded, scheduled, invalid, rejected (validation
    failed) and illustrative claims are history only, as are claims whose id
    appears more than once in the register.
    """
    if not isinstance(claims, list):
        return []
    counts: dict[str, int] = {}
    for claim in claims:
        if isinstance(claim, dict):
            claim_id = claim.get("claim_id")
            if isinstance(claim_id, str) and claim_id:
                counts[claim_id] = counts.get(claim_id, 0) + 1
    citable: set[str] = set()
    for claim in claims:
        if not isinstance(claim, dict):
            continue
        claim_id = claim.get("claim_id")
        if not isinstance(claim_id, str) or not claim_id:
            continue
        if counts.get(claim_id, 0) != 1:
            continue
        if claim.get("illustrative_only") is not False:
            continue
        if statuses.get(claim_id) == "active":
            citable.add(claim_id)
    return sorted(citable)
