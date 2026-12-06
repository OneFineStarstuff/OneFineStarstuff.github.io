import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.validate_gien_dossiers import (
    DEFAULT_SCHEMA_PATH,
    discover_dossier_records,
    is_dossier_record,
    load_schema,
    run_validation,
    validate_record,
)


def _minimal_record() -> dict:
    """Return a schema-valid SIMULATED dossier record (reserved example ID)."""
    zero_root = "0x" + "0" * 64
    indices = {
        name: {"value": 0.0, "delta": 0.0, "threshold_state": "GREEN"}
        for name in (
            "S_sys",
            "G-SRI",
            "C-SRI",
            "CGR-I",
            "CCR-I",
            "G-SRI-VII",
            "A-SRI",
            "P-SRI",
            "p_doom",
            "p_doom_kernel",
            "delta_drift",
        )
    }
    control_domains = [
        {
            "domain": f"{index:02d}",
            "status": "GREEN",
            "owner": "SIMULATED",
        }
        for index in range(1, 11)
    ]
    return {
        "schema_version": "1.0.0",
        "dossier_id": "GIEN-DOSSIER-2026-0000",
        "evaluation_window": {
            "start": "2026-12-07T09:00:00Z",
            "end": "2026-12-08T09:00:00Z",
        },
        "data_classification": "SIMULATED_PLACEHOLDER_NOT_LIVE",
        "alert_level": "GREEN",
        "indices": indices,
        "control_domains": control_domains,
        "pqc_ledger": {
            "fips_references": [
                "NIST FIPS 203 (ML-KEM)",
                "NIST FIPS 204 (ML-DSA)",
                "NIST FIPS 205 (SLH-DSA)",
            ],
            "ledger_gaps": 0,
            "frozen_window_root": zero_root,
            "parent_root": zero_root,
            "object_lock": {
                "objects_verified": 0,
                "objects_total": 0,
                "mode": "COMPLIANCE",
            },
        },
        "oscal_crosswalk": {
            "oscal_version": "1.2.3",
            "revision": 0,
            "regimes": 0,
            "delta_vs_prior": 0,
            "frameworks": [
                {
                    "framework": "EU AI Act",
                    "reference": "Regulation (EU) 2024/1689",
                    "provenance": "REAL-CITATION",
                    "status": "PASS",
                }
            ],
        },
        "digital_twin": {
            "replay_id": "REPLAY-RB-2026-0000",
            "checks": 0,
            "bit_identical_percent": 100.0,
        },
        "gitops_posture": {"checks_passed": 0, "checks_total": 0},
        "readiness": {"state": "DRAFT", "certificate": "SIMULATED"},
        "provenance": "SIMULATED",
    }


class ValidateGienDossiersTests(unittest.TestCase):
    def test_real_schema_of_record_is_valid_draft07(self):
        schema, _validator = load_schema(DEFAULT_SCHEMA_PATH)
        self.assertIn("dossier_id", schema.get("properties", {}))

    def test_minimal_record_passes_schema_of_record(self):
        schema, validator = load_schema(DEFAULT_SCHEMA_PATH)
        import jsonschema

        jsonschema.validate(_minimal_record(), schema)

    def test_is_dossier_record_matches_only_canonical_ids(self):
        self.assertTrue(is_dossier_record({"dossier_id": "GIEN-DOSSIER-2026-339"}))
        self.assertFalse(is_dossier_record({"dossier_id": "GIEN-DOSSIER-26-339"}))
        self.assertFalse(is_dossier_record({"manifest_id": "PKG-GIEN-DOSSIER-0000-01"}))
        self.assertFalse(is_dossier_record(["not", "a", "dict"]))

    def test_validate_record_reports_schema_errors(self):
        _, validator = load_schema(DEFAULT_SCHEMA_PATH)
        record = _minimal_record()
        record["dossier_id"] = "DOSSIER-339"
        record["pqc_ledger"]["frozen_window_root"] = "0xNOPE"
        errors = validate_record(record, validator)
        self.assertTrue(any("dossier_id" in e for e in errors), errors)
        self.assertTrue(any("frozen_window_root" in e for e in errors), errors)

    def test_discovery_ignores_schemas_manifests_and_non_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dossier_record.json").write_text(
                json.dumps(_minimal_record()), encoding="utf-8"
            )
            (root / "not_a_record.json").write_text(
                json.dumps({"manifest_id": "PKG-GIEN-DOSSIER-0000-01"}),
                encoding="utf-8",
            )
            (root / "broken.json").write_text("{not json", encoding="utf-8")
            records = discover_dossier_records([root])
            self.assertEqual([p.name for p, _ in records], ["dossier_record.json"])

    def test_run_validation_passes_with_zero_records_and_notes_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_validation(
                schema_path=DEFAULT_SCHEMA_PATH, scan_roots=[Path(tmp)]
            )
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["records_scanned"], 0)
        self.assertIn("zero", result["note"])

    def test_run_validation_fails_on_invalid_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record = _minimal_record()
            record["data_classification"] = "LIVE_MEASUREMENT"
            (root / "bad.json").write_text(json.dumps(record), encoding="utf-8")
            result = run_validation(schema_path=DEFAULT_SCHEMA_PATH, scan_roots=[root])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["dossier_records_failed"], 1)
        self.assertTrue(
            any("data_classification" in e for e in result["failures"][0]["errors"])
        )

    def test_run_validation_require_records_enforces_minimum(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_validation(
                schema_path=DEFAULT_SCHEMA_PATH,
                scan_roots=[Path(tmp)],
                require_records=2,
            )
        self.assertEqual(result["status"], "failed")
        self.assertIn("Required at least 2", result["note"])

    def test_cli_json_contract_with_zero_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    "tools/validate_gien_dossiers.py",
                    "--json",
                    "--scan-root",
                    tmp,
                ],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parents[1]),
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "passed")
        self.assertEqual(payload["schema_draft"], "Draft-07")


if __name__ == "__main__":
    unittest.main()
