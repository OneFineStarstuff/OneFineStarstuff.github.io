"""Regression tests for the WP-193 evidence-boundary correction.

These tests validate documentation claims against the checked-in local logger.
They do not establish production cloud retention or cryptographic assurance.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_points_to_canonical_18_december_dossier_and_corrigendum():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "GIEN_Daily_Dossier_2026-12-18.md" in readme
    assert "GIEN_Daily_Dossier_2026-12-18_CORRIGENDUM.md" in readme
    assert "GIEN_Daily_Dossier_2026-12-11.md" not in readme


def test_monitoring_register_labels_s3_worm_as_unimplemented():
    register = (ROOT / "OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md").read_text(
        encoding="utf-8"
    )

    assert "does not connect to S3" in register
    assert "does not implement S3 Object Lock" in register
    assert "PRODUCTION_WORM_UNVERIFIED" in register
    assert "pqc_worm_logger writes Merkle-DAG entries to" not in register


def test_corrigendum_corrects_ml_dsa_standard_assignment():
    corrigendum = (
        ROOT / "GIEN_Daily_Dossier_2026-12-18_CORRIGENDUM.md"
    ).read_text(encoding="utf-8")

    assert "ML-DSA-87 belongs to FIPS 204" in corrigendum
    assert "FIPS 203 specifies ML-KEM" in corrigendum
    assert "SIMULATED_NOT_PQC" in corrigendum
    assert "does not implement S3 Object Lock" in corrigendum


def test_class_b_monitoring_values_are_explicitly_historical_simulation():
    register = (ROOT / "OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md").read_text(
        encoding="utf-8"
    )

    assert "historical simulated example from dossier-337" in register.lower()
    assert "not current configuration or production telemetry" in register.lower()
