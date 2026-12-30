#!/usr/bin/env python3
"""Validate the proposed GIEN PQC signed-evidence envelope artifacts.

This validator checks JSON structure, profile-registry consistency, and the
checked-in design-only fixture. It does not implement cryptography or verify
signatures, identities, certificates, trusted timestamps, or storage retention.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Iterable

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

SCHEMA_RELATIVE = Path(
    "docs/pqc-assurance/GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json"
)
REGISTRY_RELATIVE = Path("docs/pqc-assurance/GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json")
EXAMPLE_RELATIVE = Path(
    "docs/pqc-assurance/examples/design_only_signed_evidence_envelope.json"
)
CONTRACT_RELATIVE = Path(
    "docs/pqc-assurance/GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE_CONTRACT.md"
)
KEY_SCHEMA_RELATIVE = Path("docs/pqc-assurance/GIEN_PQC_KEY_LIFECYCLE.schema.json")
KEY_EXAMPLE_RELATIVE = Path(
    "docs/pqc-assurance/examples/design_only_key_lifecycle_registry.json"
)
VECTOR_RELATIVE = Path(
    "docs/pqc-assurance/examples/signing_input_vector_v1.json"
)


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate member names."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object member: {key!r}")
        result[key] = value
    return result


def loads_json_no_duplicate_keys(document: str) -> Any:
    """Parse JSON and reject duplicate keys at every object depth."""
    return json.loads(document, object_pairs_hook=_unique_object_pairs)


def _json_path(parts: Iterable[Any]) -> str:
    values = [str(part).replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(values) if values else "$"


def _load_json(path: Path) -> dict[str, Any]:
    value = loads_json_no_duplicate_keys(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("JSON document must be an object")
    return value


def validate_envelope_instance(
    schema: dict[str, Any], instance: dict[str, Any]
) -> list[str]:
    """Return schema and instance errors in deterministic order."""
    try:
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            return ["$: schema must declare JSON Schema draft 2020-12"]
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        return [f"$schema: invalid JSON Schema: {exc.message}"]

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    failures = sorted(
        validator.iter_errors(instance),
        key=lambda error: (_json_path(error.absolute_path), error.message),
    )
    return [f"{_json_path(error.absolute_path)}: {error.message}" for error in failures]


def validate_profile_registry(
    registry: dict[str, Any], schema: dict[str, Any]
) -> list[str]:
    """Ensure the proposed signature allowlist matches the envelope schema."""
    errors: list[str] = []
    if registry.get("registry_version") != "1.0.0":
        errors.append("registry_version: expected '1.0.0'")
    if registry.get("registry_status") != "proposed_internal_profile_allowlist":
        errors.append("registry_status: expected proposed internal allowlist state")

    profiles = registry.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        return errors + ["profiles: expected a non-empty list"]

    seen_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    allowed_mldsa = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
    allowed_slhdsa = {
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
    }

    for index, profile in enumerate(profiles):
        prefix = f"profiles[{index}]"
        if not isinstance(profile, dict):
            errors.append(f"{prefix}: expected an object")
            continue

        profile_id = profile.get("profile_id")
        algorithm = profile.get("signature_algorithm")
        parameter_set = profile.get("parameter_set")

        if not isinstance(profile_id, str) or not profile_id:
            errors.append(f"{prefix}.profile_id: expected a non-empty string")
        elif profile_id in seen_ids:
            errors.append(f"{prefix}.profile_id: duplicate identifier {profile_id!r}")
        else:
            seen_ids.add(profile_id)

        if not isinstance(algorithm, str):
            errors.append(f"{prefix}.signature_algorithm: expected a string")
        if not isinstance(parameter_set, str):
            errors.append(f"{prefix}.parameter_set: expected a string")
        if not isinstance(algorithm, str) or not isinstance(parameter_set, str):
            continue

        pair = (algorithm, parameter_set)
        if pair in seen_pairs:
            errors.append(
                f"{prefix}: duplicate algorithm/parameter-set pair {pair!r}"
            )
        seen_pairs.add(pair)

        expected_standard = {"ML-DSA": "FIPS 204", "SLH-DSA": "FIPS 205"}.get(
            algorithm
        )
        if expected_standard is None:
            errors.append(f"{prefix}.signature_algorithm: unsupported signing family")
        elif profile.get("standard") != expected_standard:
            errors.append(
                f"{prefix}.standard: {algorithm} profiles must "
                f"identify {expected_standard}"
            )

        if profile.get("intended_use") != "digital_signature":
            errors.append(f"{prefix}.intended_use: only digital_signature is permitted")
        if profile.get("production_approved") is not False:
            errors.append(f"{prefix}.production_approved: must remain false")

        if algorithm == "ML-DSA" and parameter_set not in allowed_mldsa:
            errors.append(
                f"{prefix}.parameter_set: not a recognized ML-DSA parameter set"
            )
        elif algorithm == "SLH-DSA" and parameter_set not in allowed_slhdsa:
            errors.append(
                f"{prefix}.parameter_set: not a recognized SLH-DSA parameter set"
            )
        elif algorithm == "ML-KEM" or parameter_set.startswith("ML-KEM-"):
            errors.append(f"{prefix}: ML-KEM is not a signature algorithm")

    separation = registry.get("explicit_separation")
    if not isinstance(separation, dict):
        errors.append("explicit_separation: expected an object")
    else:
        excluded = separation.get("not_signature_algorithms")
        if not isinstance(excluded, list) or "ML-KEM" not in excluded:
            errors.append(
                "explicit_separation: ML-KEM must be excluded from signing profiles"
            )

    governance = registry.get("governance")
    if not isinstance(governance, dict):
        errors.append("governance: expected an object")
    else:
        required_governance = {
            "profile_allowlist_is_not_a_deployment_approval": True,
            "production_approval_state": "not_granted",
            "provider_selection": "not_selected",
            "cryptographic_module_validation": "not_assessed",
            "key_custody": "not_configured",
        }
        for field, expected in required_governance.items():
            if governance.get(field) != expected:
                errors.append(f"governance.{field}: expected {expected!r}")

    definitions = schema.get("$defs", {})
    header_schema = (
        definitions.get("protected_header", {})
        if isinstance(definitions, dict)
        else {}
    )
    header_properties = (
        header_schema.get("properties", {})
        if isinstance(header_schema, dict)
        else {}
    )
    parameter_schema = (
        header_properties.get("parameter_set", {})
        if isinstance(header_properties, dict)
        else {}
    )
    enum_values = (
        parameter_schema.get("enum")
        if isinstance(parameter_schema, dict)
        else None
    )
    if not isinstance(enum_values, list) or not all(
        isinstance(value, str) for value in enum_values
    ):
        errors.append("schema protected_header.parameter_set: expected string enum")
        schema_parameter_sets: set[str] = set()
    else:
        schema_parameter_sets = set(enum_values)

    registry_parameter_sets = {
        parameter_set
        for _, parameter_set in seen_pairs
    }
    if schema_parameter_sets != registry_parameter_sets:
        errors.append(
            "schema/profile registry mismatch: parameter-set enums must match exactly"
        )

    return errors



def _is_ascii_jcs_vector_value(value: Any) -> bool:
    """Restrict the regression vector to the ASCII/integer JCS subset."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return value.isascii()
    if type(value) is int:
        return value >= 0
    if isinstance(value, list):
        return all(_is_ascii_jcs_vector_value(item) for item in value)
    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and key.isascii()
            and _is_ascii_jcs_vector_value(item)
            for key, item in value.items()
        )
    return False


def validate_signing_input_vector(vector: dict[str, Any]) -> list[str]:
    """Verify a constrained JCS signing-input composition fixture.

    This intentionally is not a general RFC 8785 implementation. The vector
    restricts keys and strings to ASCII and numbers to non-negative integers.
    Production implementations must use a conforming JCS library.
    """
    errors: list[str] = []
    if vector.get("vector_scope") != "canonical_signing_input_composition_only":
        errors.append("vector_scope: unexpected scope")
    if vector.get("canonicalization_profile") != "RFC8785-JCS":
        errors.append("canonicalization_profile: expected RFC8785-JCS")
    if vector.get("signature") is not None:
        errors.append("signature: composition vector must not contain signature bytes")

    protected = vector.get("protected")
    statement = vector.get("statement")
    expected = vector.get("expected")
    if not isinstance(protected, dict):
        return errors + ["protected: expected an object"]
    if not isinstance(statement, dict):
        return errors + ["statement: expected an object"]
    if not isinstance(expected, dict):
        return errors + ["expected: expected an object"]

    if not _is_ascii_jcs_vector_value(protected):
        errors.append("protected: vector permits only ASCII strings and non-negative integers")
    if not _is_ascii_jcs_vector_value(statement):
        errors.append("statement: vector permits only ASCII strings and non-negative integers")

    try:
        canonical_protected = json.dumps(
            protected,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        canonical_statement = json.dumps(
            statement,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        return errors + [f"canonicalization: unable to serialize vector: {exc}"]

    if expected.get("canonical_protected_jcs") != canonical_protected:
        errors.append("expected.canonical_protected_jcs: mismatch")
    if expected.get("canonical_statement_jcs") != canonical_statement:
        errors.append("expected.canonical_statement_jcs: mismatch")

    domain_separator = protected.get("domain_separator")
    signing_profile = protected.get("signing_input_profile")
    if not isinstance(domain_separator, str) or not isinstance(signing_profile, str):
        errors.append("protected: domain separator and signing profile must be strings")
        return errors

    preimage = (
        domain_separator
        + "\0"
        + signing_profile
        + "\0"
        + canonical_protected
        + "\0"
        + canonical_statement
    ).encode("utf-8")
    actual_hex = preimage.hex()
    actual_digest = hashlib.sha384(preimage).hexdigest()

    if expected.get("signing_input_hex") != actual_hex:
        errors.append("expected.signing_input_hex: mismatch")
    if expected.get("signing_input_sha384") != actual_digest:
        errors.append("expected.signing_input_sha384: mismatch")

    return errors


def validate_key_lifecycle_registry(
    registry: dict[str, Any], schema: dict[str, Any]
) -> list[str]:
    """Validate key inventory structure and enforce the design-only boundary."""
    errors = validate_envelope_instance(schema, registry)
    if registry.get("registry_state") == "design_only":
        if registry.get("entries") != []:
            errors.append("entries: design-only key registry must remain empty")
        governance = registry.get("governance")
        expected = {
            "provider_selection": "not_selected",
            "key_custody": "not_configured",
            "identity_binding": "not_configured",
            "revocation_service": "not_configured",
            "cryptographic_module_validation": "not_assessed",
            "production_approval": False,
        }
        if not isinstance(governance, dict):
            errors.append("governance: expected a design-only governance object")
        else:
            for field, value in expected.items():
                if governance.get(field) != value:
                    errors.append(
                        f"governance.{field}: design-only registry requires {value!r}"
                    )

        limitations = registry.get("assurance_limitations")
        required = {
            "design_only_no_key_entries",
            "no_private_key_material_in_registry",
            "key_custody_not_implemented",
            "identity_binding_not_implemented",
            "revocation_service_not_implemented",
            "production_approval_not_granted",
        }
        if not isinstance(limitations, list):
            errors.append("assurance_limitations: expected a list")
        else:
            missing = sorted(required.difference(limitations))
            if missing:
                errors.append(
                    "assurance_limitations: missing " + ", ".join(missing)
                )

    return errors


def validate_pqc_evidence_package(root: Path) -> list[str]:
    """Validate the schema, profile registry, contract, and design-only example."""
    root = root.resolve()
    paths = (
        SCHEMA_RELATIVE,
        REGISTRY_RELATIVE,
        EXAMPLE_RELATIVE,
        CONTRACT_RELATIVE,
        KEY_SCHEMA_RELATIVE,
        KEY_EXAMPLE_RELATIVE,
        VECTOR_RELATIVE,
    )
    missing = [path for path in paths if not (root / path).is_file()]
    if missing:
        return [f"{path}: required artifact is missing" for path in missing]

    try:
        schema = _load_json(root / SCHEMA_RELATIVE)
        registry = _load_json(root / REGISTRY_RELATIVE)
        example = _load_json(root / EXAMPLE_RELATIVE)
        key_schema = _load_json(root / KEY_SCHEMA_RELATIVE)
        key_example = _load_json(root / KEY_EXAMPLE_RELATIVE)
        vector = _load_json(root / VECTOR_RELATIVE)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [f"unable to load PQC assurance JSON artifact: {exc}"]

    errors: list[str] = []
    errors.extend(
        f"{EXAMPLE_RELATIVE}: {message}"
        for message in validate_envelope_instance(schema, example)
    )
    errors.extend(
        f"{REGISTRY_RELATIVE}: {message}"
        for message in validate_profile_registry(registry, schema)
    )
    errors.extend(
        f"{KEY_EXAMPLE_RELATIVE}: {message}"
        for message in validate_key_lifecycle_registry(key_example, key_schema)
    )
    errors.extend(
        f"{VECTOR_RELATIVE}: {message}"
        for message in validate_signing_input_vector(vector)
    )

    if example.get("envelope_state") != "design_only":
        errors.append(f"{EXAMPLE_RELATIVE}: fixture must remain design_only")
    if example.get("signature") is not None:
        errors.append(f"{EXAMPLE_RELATIVE}: fixture must not contain signature bytes")

    statement = example.get("statement")
    if not isinstance(statement, dict):
        errors.append(f"{EXAMPLE_RELATIVE}: statement must be an object")
    else:
        if statement.get("claim_status") != "DESIGN_ONLY":
            errors.append(f"{EXAMPLE_RELATIVE}: claim_status must remain DESIGN_ONLY")
        payload = statement.get("payload")
        if not isinstance(payload, dict):
            errors.append(f"{EXAMPLE_RELATIVE}: payload must be an object")
        else:
            digest = payload.get("digest")
            if not isinstance(digest, dict):
                errors.append(f"{EXAMPLE_RELATIVE}: payload.digest must be an object")
            elif (
                payload.get("byte_length") != 0
                or digest.get("value") != hashlib.sha384(b"").hexdigest()
            ):
                errors.append(
                    f"{EXAMPLE_RELATIVE}: empty fixture payload must use its exact "
                    "SHA-384 digest"
                )

    header = example.get("protected")
    if isinstance(header, dict):
        if header.get("key_id") != "DESIGN_ONLY_NO_KEY_CONFIGURED":
            errors.append(
                f"{EXAMPLE_RELATIVE}: key_id must remain an explicit "
                "unconfigured sentinel"
            )
        if header.get("public_key_fingerprint_sha384") != "0" * 96:
            errors.append(
                f"{EXAMPLE_RELATIVE}: public-key fingerprint must remain the "
                "documented all-zero sentinel"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the GIEN PQC signed-evidence envelope contract artifacts."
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

    errors = validate_pqc_evidence_package(args.root)
    result = {
        "artifact": "GIEN-PQC-SIGNED-EVIDENCE-ENVELOPE-001",
        "status": "failed" if errors else "passed",
        "errors": errors,
        "cryptographic_signature_verification": "not_performed",
        "identity_validation": "not_performed",
        "trusted_timestamp_verification": "not_performed",
        "retention_verification": "not_performed",
        "production_approval": "not_granted",
    }

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif errors:
        print("[FAIL] GIEN PQC evidence-envelope artifact validation failed.")
        for error in errors:
            print(f"- {error}")
    else:
        print(
            "[PASS] GIEN PQC evidence-envelope schema, profile registry, and "
            "design-only fixture validated."
        )
        print(
            "[INFO] No cryptographic signature, identity, timestamp, retention, "
            "or production control was verified."
        )

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
