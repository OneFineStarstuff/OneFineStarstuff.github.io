"""Contract tests for ruleset, evidence envelope schema and Merkle sealer."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RULESET = ROOT / "rulesets" / "main.ruleset.json"
SCHEMA = ROOT / "schemas" / "evidence-envelope.schema.json"
VALIDATE = ROOT / "scripts" / "validate_ruleset.py"
BUNDLE = ROOT / "scripts" / "evidence_bundle.py"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, cwd=ROOT
    )


def test_ruleset_enforces_non_empty_required_checks_and_no_bypass() -> None:
    result = run(str(VALIDATE), str(RULESET))
    assert result.returncode == 0, result.stdout + result.stderr
    doc = json.loads(RULESET.read_text(encoding="utf-8"))
    assert doc["bypass_actors"] == []
    assert doc["rules"][0]["parameters"]["required_status_checks"]


def test_validator_rejects_empty_checks_zero_approvals_and_bypass(
    tmp_path: Path,
) -> None:
    doc = json.loads(RULESET.read_text(encoding="utf-8"))
    doc["rules"][0]["parameters"]["required_status_checks"] = []
    doc["rules"][1]["parameters"]["required_approving_review_count"] = 0
    doc["bypass_actors"] = [
        {"actor_id": 1, "actor_type": "OrganizationAdmin", "bypass_mode": "always"}
    ]
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps(doc), encoding="utf-8")
    result = run(str(VALIDATE), str(broken))
    assert result.returncode == 1
    assert "required_status_checks is empty" in result.stdout


def test_evidence_bundle_seals_verifies_and_detects_tamper(tmp_path: Path) -> None:
    (tmp_path / "gates").mkdir()
    (tmp_path / "gates" / "g01.txt").write_text("signed\n", encoding="utf-8")
    manifest = tmp_path / "evidence-manifest.json"
    built = run(str(BUNDLE), "build", "--dir", str(tmp_path), "--out", str(manifest))
    assert built.returncode == 0, built.stdout + built.stderr
    verified = run(
        str(BUNDLE), "verify", "--dir", str(tmp_path), "--manifest", str(manifest)
    )
    assert verified.returncode == 0, verified.stdout
    (tmp_path / "gates" / "g01.txt").write_text("tampered\n", encoding="utf-8")
    tampered = run(
        str(BUNDLE), "verify", "--dir", str(tmp_path), "--manifest", str(manifest)
    )
    assert tampered.returncode == 1
    assert "digest mismatch" in tampered.stdout


def test_evidence_bundle_refuses_empty_directory(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = run(
        str(BUNDLE), "build", "--dir", str(empty), "--out", str(tmp_path / "m.json")
    )
    assert result.returncode != 0


def test_evidence_envelope_requires_receipt_for_verified() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
    )
    envelope = {
        "evidence_id": "ev_20270102",
        "source": {
            "system": "trust-backbone",
            "record_id": "run/123",
            "revision": "61ff01d",
        },
        "digest": {"algorithm": "sha256", "value": "a" * 64},
        "timestamps": {
            "created_at": "2027-01-02T01:00:00Z",
            "processed_at": "2027-01-02T01:00:05Z",
        },
        "privacy_classification": "INTERNAL",
        "retention_reference": "worm://bucket/10y",
        "provenance": {
            "state": "UNVERIFIED",
            "lifecycle": "TESTED",
            "verification": "UNVERIFIED",
            "authority": "NOT_ASSESSED",
        },
    }
    assert not list(validator.iter_errors(envelope))
    envelope["provenance"]["verification"] = "VERIFIED"
    assert list(validator.iter_errors(envelope))
