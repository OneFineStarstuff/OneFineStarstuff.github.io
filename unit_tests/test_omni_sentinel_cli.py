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
    """Install a fake OmniSentinel class and return the instances it creates."""
    instances = []

    class FakeSentinel:
        """Minimal stand-in for the CLI's OmniSentinel class."""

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
            """Record the run arguments instead of starting a monitoring loop."""
            self.run_arguments = {
                "duration_sec": duration_sec,
                "verbose": verbose,
            }

        @staticmethod
        def export_audit_log(_path):
            """No-op stand-in for the real audit log export."""
            return None

    monkeypatch.setattr(module, "OmniSentinel", FakeSentinel)
    return instances


@pytest.mark.parametrize("duration", ["0", "-1"])
def test_main_rejects_nonpositive_duration_without_continuous(monkeypatch, duration):
    """A non-positive duration must fail unless --continuous is given."""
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
    """--continuous must map a zero duration to an explicit infinite run."""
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
    """A positive duration must reach the monitor unchanged."""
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
    """A zero-duration run must exit before sampling any telemetry."""
    module = load_cli_module(monkeypatch)
    sample_calls = []

    class NeverSampleMonitor:
        """Monitor double that fails if the loop ever samples telemetry."""

        sample_interval_ms = 100

        @staticmethod
        def sample(_phase):
            """Record the call and fail the test if sampling ever happens."""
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


def test_run_rejects_negative_duration(monkeypatch):
    """A negative duration must be rejected outright."""
    module = load_cli_module(monkeypatch)
    sentinel = object.__new__(module.OmniSentinel)

    with pytest.raises(ValueError, match="duration_sec must be non-negative"):
        sentinel.run(duration_sec=-1)


def test_get_history_with_zero_limit_returns_empty_list(monkeypatch):
    """A zero history limit must return no telemetry samples."""
    module = load_cli_module(monkeypatch)
    monitor = module.TelemetryMonitor()
    monitor.telemetry_history = [object(), object()]

    assert monitor.get_history(last_n=0) == []


def test_get_history_rejects_negative_limit(monkeypatch):
    """Negative history limits must be rejected instead of slicing unexpectedly."""
    module = load_cli_module(monkeypatch)
    monitor = module.TelemetryMonitor()
    monitor.telemetry_history = [object(), object()]

    with pytest.raises(ValueError, match="last_n must be non-negative or None"):
        monitor.get_history(last_n=-1)


def test_get_history_returns_requested_tail(monkeypatch):
    """A positive history limit must return only the requested newest samples."""
    module = load_cli_module(monkeypatch)
    monitor = module.TelemetryMonitor()
    monitor.telemetry_history = [1, 2, 3]

    assert monitor.get_history(last_n=2) == [2, 3]
