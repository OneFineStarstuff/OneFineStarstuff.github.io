"""Regression tests for the WP-193 evidence-boundary correction.

These tests validate documentation claims against the checked-in local logger.
They do not establish production cloud retention or cryptographic assurance.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_points_to_current_canonical_dossier_and_corrigendum():
    # Updated 2027-01-01: README advanced to dossier 365 (2026-12-31) in f6c3169
    # before this pin was updated, so Python CI failed on main. Pin the current
    # canonical dossier instead of a superseded one.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "GIEN_Daily_Dossier_2026-12-31.md" in readme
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
    corrigendum = (ROOT / "GIEN_Daily_Dossier_2026-12-18_CORRIGENDUM.md").read_text(
        encoding="utf-8"
    )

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


def test_ci_register_replaces_the_stale_trust_gate_failure_note():
    register = (ROOT / "OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md").read_text(
        encoding="utf-8"
    )

    assert "56d8aa9be2e9e1fb1efebc903c85a971224762cd" in register
    assert "representative push-event checks succeeded" in register
    assert "45afcd32" in register
    assert "do not establish" in register
    assert "trust-gates step currently fails at workflow parse level" not in register


def test_local_logger_payload_is_explicitly_simulated_not_production_worm():
    logger = (ROOT / "pqc_worm_logger.py").read_text(encoding="utf-8")

    assert '"storage_mode": "local_simulation"' in logger
    assert '"object_lock_metadata_simulated": True' in logger
    assert '"signature_state": "SIMULATED_NOT_PQC"' in logger
    assert "SHA384_CANONICAL_BATCH_DIGEST_NOT_A_MERKLE_TREE" in logger
    assert "does not write to S3" in logger
