"""Regression tests for the finite-duration Omni-Sentinel CLI."""

import importlib
import sys
from types import SimpleNamespace

import pytest


def load_cli_module(monkeypatch):
    """Load the CLI without requiring telemetry dependencies for these tests."""
    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace())
    module = sys.modules.get("omni_sentinel_cli")
    if module is not None:
        return importlib.reload(module)
    return importlib.import_module("omni_sentinel_cli")


def install_fake_sentinel(monkeypatch, module):
    instances = []

    class FakeSentinel:
        def __init__(self, sample_interval_ms):
            self.sample_interval_ms = sample_interval_ms
            self.monitor = SimpleNamespace(
                region=None,
                seed=None,
                get_history=lambda: [],
            )
            self.engine = SimpleNamespace(audit_log=[])
            self.phase = SimpleNamespace(name="TERMINATED")
            self.run_arguments = None
            instances.append(self)

        def run(self, duration_sec=None, verbose=False):
            self.run_arguments = {
                "duration_sec": duration_sec,
                "verbose": verbose,
            }

        def export_audit_log(self, _path):
            return None

    monkeypatch.setattr(module, "OmniSentinel", FakeSentinel)
    return instances


@pytest.mark.parametrize("duration", ["0", "-1"])
def test_main_rejects_nonpositive_duration_without_continuous(
    monkeypatch, duration
):
    module = load_cli_module(monkeypatch)
    instances = install_fake_sentinel(monkeypatch, module)
    monkeypatch.setattr(
        sys,
        "argv",
        ["omni_sentinel_cli.py", "--duration", duration],
    )

    with pytest.raises(SystemExit) as exc_info:
        module.main()

    assert exc_info.value.code == 2
    assert instances == []


def test_main_requires_explicit_continuous_opt_in_for_zero_duration(monkeypatch):
    module = load_cli_module(monkeypatch)
    instances = install_fake_sentinel(monkeypatch, module)
    monkeypatch.setattr(
        sys,
        "argv",
        ["omni_sentinel_cli.py", "--duration", "0", "--continuous"],
    )

    module.main()

    assert len(instances) == 1
    assert instances[0].run_arguments == {
        "duration_sec": None,
        "verbose": False,
    }


def test_main_passes_positive_duration_to_monitor(monkeypatch):
    module = load_cli_module(monkeypatch)
    instances = install_fake_sentinel(monkeypatch, module)
    monkeypatch.setattr(
        sys,
        "argv",
        ["omni_sentinel_cli.py", "--duration", "15"],
    )

    module.main()

    assert len(instances) == 1
    assert instances[0].run_arguments == {
        "duration_sec": 15,
        "verbose": False,
    }


def test_run_with_zero_duration_stops_before_sampling(monkeypatch):
    module = load_cli_module(monkeypatch)
    sample_calls = []

    class NeverSampleMonitor:
        sample_interval_ms = 100

        def sample(self, _phase):
            sample_calls.append(True)
            raise AssertionError("zero-duration run must not sample telemetry")

    sentinel = object.__new__(module.OmniSentinel)
    sentinel.running = False
    sentinel.phase = module.PhaseState.INIT
    sentinel.monitor = NeverSampleMonitor()
    sentinel.shutdown_event = SimpleNamespace(is_set=lambda: False)
    sentinel._log_phase_transition = lambda *_args: None

    monkeypatch.setattr(module.time, "monotonic", lambda: 100.0)

    sentinel.run(duration_sec=0)

    assert sample_calls == []
    assert sentinel.running is False

def test_run_rejects_negative_duration():
    module = importlib.import_module("omni_sentinel_cli")
    sentinel = object.__new__(module.OmniSentinel)

    with pytest.raises(ValueError, match="duration_sec must be non-negative"):
        sentinel.run(duration_sec=-1)
