"""Tests for the local in-memory ML-DSA-65 evidence-signing harness."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import pytest  # noqa: E402

from pqc_worm_logger_v2 import PQCWormLoggerV2, ALG  # noqa: E402


def _fill(log, n):
    for i in range(n):
        log.add_entry({"event_id": f"e{i}", "control_id": "cry-02", "decision": "allow"})
    log.commit_batch()


def test_alg_is_ml_dsa_65():
    assert ALG == "ML-DSA-65"


def test_chain_verifies_clean_in_memory_only():
    log = PQCWormLoggerV2(batch_size_threshold=3)
    _fill(log, 7)
    report = log.verify_chain()
    assert report["status"] == "VERIFIED"
    assert report["batches"] == 3
    assert report["verification_scope"] == "local_in_memory_software_only"
    assert report["persistence"] == "in_memory_only"
    assert report["worm_enforcement"] == "not_implemented"
    assert not report["errors"]


def test_retention_metadata_is_descriptive_not_cloud_enforced():
    log = PQCWormLoggerV2(batch_size_threshold=2)
    _fill(log, 2)
    retention = log._chain[0].retention
    assert retention["mode_label"] == "COMPLIANCE"
    assert "retain_until" in retention
    assert retention["enforcement"] == "not_implemented"
    assert retention["storage"] == "in_memory_metadata_only"


def test_retention_metadata_tampering_is_detected():
    log = PQCWormLoggerV2(batch_size_threshold=2)
    _fill(log, 2)
    log._chain[0].retention["retain_until"] = "2000-01-01T00:00:00+00:00"

    report = log.verify_chain()

    assert report["status"] == "FAILED"
    assert any("retention" in error.lower() for error in report["errors"])


def test_tamper_entry_detected():
    log = PQCWormLoggerV2(batch_size_threshold=2)
    _fill(log, 4)
    log._chain[0].entries[0]["decision"] = "TAMPERED"
    report = log.verify_chain()
    assert report["status"] == "FAILED"


def test_chain_reorder_detected():
    log = PQCWormLoggerV2(batch_size_threshold=2)
    _fill(log, 6)
    # Swap two batches -> hash linkage breaks.
    log._chain[0], log._chain[1] = log._chain[1], log._chain[0]
    report = log.verify_chain()
    assert report["status"] == "FAILED"


def test_signature_forgery_detected():
    log = PQCWormLoggerV2(batch_size_threshold=2)
    _fill(log, 2)
    sig = bytearray(bytes.fromhex(log._chain[0].signature_hex))
    sig[0] ^= 0xFF
    log._chain[0].signature_hex = sig.hex()
    report = log.verify_chain()
    assert report["status"] == "FAILED"
