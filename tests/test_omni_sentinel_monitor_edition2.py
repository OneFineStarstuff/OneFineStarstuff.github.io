"""Regression tests for Omni-Sentinel monitor Edition 2.

The monitor is a fictional simulation. These tests verify software behavior and
must not be interpreted as production S3 or hardware-attestation assurance.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest


def load_monitor(monkeypatch):
    """Load the monitor with isolated telemetry and WORM dependencies."""
    cli = types.ModuleType("omni_sentinel_cli")

    class FakeTelemetrySnapshot:
        def __init__(self, **values):
            self.__dict__.update(values)

        def to_dict(self):
            return dict(self.__dict__)

    cli.PhaseState = SimpleNamespace(
        MONITORING=SimpleNamespace(value="MONITORING")
    )
    cli.TelemetrySnapshot = FakeTelemetrySnapshot

    worm = types.ModuleType("pqc_worm_logger")

    class FakePQCWormLogger:
        def __init__(self, *args, **kwargs):
            self.batch = []

        def add_entry(self, entry):
            self.batch.append(entry)
            return None

        def commit_batch(self):
            if not self.batch:
                return False
            self.batch.clear()
            return True

    worm.PQCWORMLogger = FakePQCWormLogger
    monkeypatch.setitem(sys.modules, "omni_sentinel_cli", cli)
    monkeypatch.setitem(sys.modules, "pqc_worm_logger", worm)

    monitor_path = Path(__file__).resolve().parents[1] / "omni_sentinel_24h_monitor.py"
    spec = importlib.util.spec_from_file_location(
        "omni_sentinel_24h_monitor_under_test", monitor_path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_batch(batch_id: str, timestamp: str, data: list[dict]) -> dict:
    digest = hashlib.sha384(
        json.dumps(data, sort_keys=True).encode()
    ).hexdigest()
    return {
        "batch_id": batch_id,
        "timestamp": timestamp,
        "object_lock_mode": "COMPLIANCE",
        "retention_period": "10y",
        "storage_mode": "local_simulation",
        "evidence_state": "SIMULATED",
        "object_lock_metadata_simulated": True,
        "digest_semantics": "SHA384_CANONICAL_BATCH_DIGEST_NOT_A_MERKLE_TREE",
        "merkle_root": digest,
        "data": data,
    }


def write_batch(directory: Path, filename: str, payload: dict) -> None:
    (directory / filename).write_text(
        json.dumps(payload), encoding="utf-8"
    )


def test_verifier_fails_closed_when_a_committed_batch_is_expected(
    tmp_path, monkeypatch
):
    module = load_monitor(monkeypatch)
    monkeypatch.chdir(tmp_path)

    assert module.WORMObjectLockVerifier().verify_latest() is False


def test_verifier_selects_latest_batch_by_timestamp_not_filename(
    tmp_path, monkeypatch
):
    module = load_monitor(monkeypatch)
    monkeypatch.chdir(tmp_path)

    older = make_batch(
        "older",
        "2026-12-03T09:00:00+00:00",
        [{"event": "older"}],
    )
    newer = make_batch(
        "newer",
        "2026-12-03T10:00:00+00:00",
        [{"event": "newer"}],
    )
    # Deliberately give the newer batch the lexically earlier filename.
    write_batch(tmp_path, "worm_batch_zzz.json", older)
    write_batch(tmp_path, "worm_batch_aaa.json", newer)

    verifier = module.WORMObjectLockVerifier()
    assert verifier.verify_latest() is True
    assert verifier.last_verified_batch_id == "newer"


def test_verifier_rejects_invalid_latest_batch_even_when_older_batch_is_valid(
    tmp_path, monkeypatch
):
    module = load_monitor(monkeypatch)
    monkeypatch.chdir(tmp_path)

    older = make_batch(
        "older",
        "2026-12-03T09:00:00+00:00",
        [{"event": "older"}],
    )
    newer = make_batch(
        "newer",
        "2026-12-03T10:00:00+00:00",
        [{"event": "newer"}],
    )
    newer["merkle_root"] = "0" * 96
    write_batch(tmp_path, "worm_batch_zzz.json", older)
    write_batch(tmp_path, "worm_batch_aaa.json", newer)

    assert module.WORMObjectLockVerifier().verify_latest() is False


def test_interval_scheduler_uses_seconds_independent_of_loop_frequency(
    monkeypatch,
):
    module = load_monitor(monkeypatch)
    scheduler = module.IntervalScheduler(interval_seconds=300, start_time=1000)

    assert scheduler.due(now=1299) is False
    assert scheduler.due(now=1300) is True
    assert scheduler.due(now=1300) is False
    assert scheduler.due(now=1600) is True


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf")])
def test_interval_scheduler_rejects_non_positive_or_non_finite_values(
    monkeypatch, value
):
    module = load_monitor(monkeypatch)
    with pytest.raises(ValueError, match="interval_seconds"):
        module.IntervalScheduler(interval_seconds=value, start_time=0)


def test_alerting_engine_requires_two_clean_cycles_and_ack_to_deescalate(
    monkeypatch,
):
    module = load_monitor(monkeypatch)
    engine = module.AlertingEngine()

    assert engine.evaluate(90, True, True)[0] == module.AlertLevel.RED
    assert engine.evaluate(10, True, True)[0] == module.AlertLevel.RED
    assert engine.evaluate(10, True, True)[0] == module.AlertLevel.RED

    engine.acknowledge_deescalation()
    assert engine.evaluate(10, True, True)[0] == module.AlertLevel.GREEN



def test_local_worm_logger_marks_storage_and_signature_as_simulated(
    tmp_path, monkeypatch
):
    from pqc_worm_logger import PQCWORMLogger

    monkeypatch.chdir(tmp_path)
    logger = PQCWORMLogger(batch_size_threshold=0)
    assert logger.add_entry({"event": "test"}) is True
    assert logger.commit_batch() is True

    artifacts = list(tmp_path.glob("worm_batch_*.json"))
    assert len(artifacts) == 1
    payload = json.loads(artifacts[0].read_text(encoding="utf-8"))
    assert payload["evidence_state"] == "SIMULATED"
    assert payload["storage_mode"] == "local_simulation"
    assert payload["object_lock_metadata_simulated"] is True
    assert payload["signature_state"] == "SIMULATED_NOT_PQC"
    assert payload["signature_scheme"] == "HMAC-SHA512-DEMO-PLACEHOLDER"
    assert "pqc_signature" not in payload



def test_failed_new_batch_write_overrides_a_valid_older_batch():
    from omni_sentinel_24h_monitor import resolve_worm_status

    assert (
        resolve_worm_status(
            previous_status=True,
            commit_succeeded=False,
            verification_result=True,
        )
        is False
    )


def test_successful_verification_clears_unknown_state():
    from omni_sentinel_24h_monitor import resolve_worm_status

    assert (
        resolve_worm_status(
            previous_status=None,
            commit_succeeded=True,
            verification_result=True,
        )
        is True
    )


def test_no_new_verification_preserves_last_known_state():
    from omni_sentinel_24h_monitor import resolve_worm_status

    assert (
        resolve_worm_status(
            previous_status=False,
            commit_succeeded=None,
            verification_result=None,
        )
        is False
    )
