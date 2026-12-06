#!/usr/bin/env python3
"""Validate GIEN daily dossier JSON records against the WP-146 schema of record.

[FICTIONAL] GIEN, Omni-Sentinel, Sentinel v2.4, and every index or control
referenced by the dossier schema are fictional supervisory constructs. All
dossier values are SIMULATED placeholders; this tool performs structural
validation only and never asserts that any value is a live measurement.

The validator discovers candidate dossier records by scanning JSON files for
objects whose ``dossier_id`` matches the canonical GIEN dossier identifier
pattern. Each discovered record is validated against
``templates/gien_daily_dossier_schema.json`` (Draft-07). Repositories that do
not yet contain produced dossier records pass with an explicit zero-record
result so the gate can be wired into CI before the first dossier ships; use
``--require-records`` to enforce a minimum record count instead.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_PATH = ROOT / "templates/gien_daily_dossier_schema.json"
DEFAULT_SCAN_ROOTS = (
    ROOT / "docs/reports/artifacts",
    ROOT / "artifacts",
    ROOT / "templates",
)
DOSSIER_ID_PATTERN = re.compile(r"^GIEN-DOSSIER-[0-9]{4}-[0-9]{3,4}$")
SCHEMA_DRAFT = "Draft-07"


def load_schema(schema_path: Path):
    """Load and compile the dossier schema of record, returning (schema, validator)."""
    try:
        import jsonschema
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise SystemExit(
            "jsonschema is required to validate GIEN dossier records; "
            "install docs/schemas/requirements-governance.txt"
        ) from exc

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator_cls = jsonschema.validators.validator_for(schema)
    if validator_cls.__name__ != "Draft7Validator":
        raise SystemExit(
            f"Expected a {SCHEMA_DRAFT} schema of record; got $schema {schema.get('$schema')!r}"
        )
    jsonschema.Draft7Validator.check_schema(schema)
    return schema, jsonschema.Draft7Validator(schema)


def is_dossier_record(payload: object) -> bool:
    """Return True when a parsed JSON payload looks like a GIEN dossier record."""
    if not isinstance(payload, dict):
        return False
    dossier_id = payload.get("dossier_id")
    return isinstance(dossier_id, str) and bool(DOSSIER_ID_PATTERN.match(dossier_id))


def discover_dossier_records(scan_roots, extra_paths=()):
    """Return sorted (path, payload) pairs for every dossier record found.

    Explicit ``extra_paths`` are always considered. Scan roots are walked
    recursively for ``*.json`` files; only files whose parsed payload carries a
    canonical ``GIEN-DOSSIER-*`` identifier are treated as records, so schemas,
    manifests, and unrelated JSON artifacts are ignored.
    """
    candidates: dict[Path, object] = {}
    for path in extra_paths:
        path = Path(path)
        payload = _load_json_file(path)
        if payload is not None and is_dossier_record(payload):
            candidates[path] = payload
    for root in scan_roots:
        root = Path(root)
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.json")):
            if path in candidates:
                continue
            payload = _load_json_file(path)
            if payload is not None and is_dossier_record(payload):
                candidates[path] = payload
    return sorted(candidates.items())


def _load_json_file(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def validate_record(payload: dict, validator) -> list[str]:
    """Validate one dossier record, returning sorted, human-readable errors."""
    errors = []
    for error in sorted(
        validator.iter_errors(payload), key=lambda e: list(e.absolute_path)
    ):
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        errors.append(f"{location}: {error.message}")
    return errors


def run_validation(
    schema_path=DEFAULT_SCHEMA_PATH,
    scan_roots=DEFAULT_SCAN_ROOTS,
    extra_paths=(),
    require_records: int = 0,
) -> dict:
    """Validate every discovered dossier record and return a result payload."""
    schema, validator = load_schema(Path(schema_path))
    records = discover_dossier_records(scan_roots, extra_paths)
    failures = []
    for path, payload in records:
        errors = validate_record(payload, validator)
        if errors:
            failures.append(
                {
                    "path": str(path),
                    "dossier_id": payload.get("dossier_id"),
                    "errors": errors,
                }
            )
    record_count = len(records)
    failed = bool(failures) or record_count < require_records
    result = {
        "status": "failed" if failed else "passed",
        "schema": str(Path(schema_path)),
        "schema_draft": SCHEMA_DRAFT,
        "records_scanned": record_count,
        "dossier_records_validated": record_count - len(failures),
        "dossier_records_failed": len(failures),
        "required_records": require_records,
        "failures": failures,
    }
    if record_count == 0 and require_records == 0:
        result["note"] = (
            "No produced GIEN dossier records found; validation passed with zero "
            "records. Use --require-records to enforce a minimum once dossiers ship."
        )
    if record_count < require_records:
        result[
            "note"
        ] = f"Required at least {require_records} dossier record(s); found {record_count}."
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--schema",
        default=str(DEFAULT_SCHEMA_PATH),
        help="Path to the dossier JSON Schema of record (default: %(default)s)",
    )
    parser.add_argument(
        "--scan-root",
        action="append",
        default=[],
        help="Additional directory to scan recursively for dossier records",
    )
    parser.add_argument(
        "--record",
        action="append",
        default=[],
        help="Explicit dossier record path to validate (repeatable)",
    )
    parser.add_argument(
        "--require-records",
        type=int,
        default=0,
        help="Fail when fewer than N dossier records are validated (default: 0)",
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit machine-readable JSON output"
    )
    args = parser.parse_args(argv)

    scan_roots = list(DEFAULT_SCAN_ROOTS) + [Path(p) for p in args.scan_root]
    result = run_validation(
        schema_path=args.schema,
        scan_roots=scan_roots,
        extra_paths=[Path(p) for p in args.record],
        require_records=args.require_records,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"GIEN dossier validation: {result['status']} "
            f"({result['dossier_records_validated']} record(s) validated against "
            f"{result['schema']})"
        )
        for failure in result["failures"]:
            print(f"FAIL {failure['path']} ({failure['dossier_id']})")
            for error in failure["errors"]:
                print(f"  - {error}")
        if result.get("note"):
            print(result["note"])

    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
