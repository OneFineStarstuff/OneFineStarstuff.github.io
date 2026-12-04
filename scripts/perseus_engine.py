"""Simulation-only Perseus model-drift monitor.

The default invocation processes a finite sample window so CI, demos, and local
runs cannot leave an orphaned generator alive indefinitely. This is not a live
telemetry source.
"""

import argparse
import collections
import random
import signal
import time
from typing import Iterator, Optional

DEFAULT_SAMPLES = 40
DEFAULT_INTERVAL_SECONDS = 0.5
DEFAULT_SEED = 20261201


class StopRequested:
    """Signal-aware stop flag shared by the simulation loop."""

    requested = False


def simulate_data_stream(
    max_samples: int = DEFAULT_SAMPLES,
    interval_seconds: float = DEFAULT_INTERVAL_SECONDS,
    seed: int = DEFAULT_SEED,
    stop: Optional[StopRequested] = None,
) -> Iterator[dict]:
    """Generate a bounded synthetic stream of model predictions."""
    if max_samples <= 0:
        raise ValueError("max_samples must be greater than zero")
    if interval_seconds < 0:
        raise ValueError("interval_seconds must not be negative")

    rng = random.Random(seed)
    anomaly_counter = 0
    is_anomaly = False

    for _ in range(max_samples):
        if stop is not None and stop.requested:
            break

        if not is_anomaly and rng.randint(1, 40) == 1:
            is_anomaly = True
            anomaly_counter = 10
            print("\n--- Anomaly Introduced into Data Stream ---")

        if is_anomaly:
            score = rng.uniform(0.7, 0.9)
            anomaly_counter -= 1
            if anomaly_counter <= 0:
                is_anomaly = False
                print("--- Anomaly Ceased in Data Stream ---\n")
        else:
            score = rng.uniform(0.2, 0.6)

        yield {"transaction_id": rng.randint(10000, 99999), "model_score": score}

        if interval_seconds:
            time.sleep(interval_seconds)


class PerseusEngine:
    def __init__(self, window_size=20, threshold=0.2):
        """Initialize the moving-average anomaly detector."""
        self.window = collections.deque(maxlen=window_size)
        self.window_size = window_size
        self.threshold = threshold
        self.moving_average = None

    def analyze(self, data_point):
        """Analyze one synthetic data point for statistical anomalies."""
        score = data_point["model_score"]
        self.window.append(score)

        if len(self.window) < self.window_size:
            return

        new_moving_average = sum(self.window) / self.window_size

        if self.moving_average is not None:
            deviation = abs(new_moving_average - self.moving_average)
            if deviation > self.threshold:
                print("\n***PERSEUS ALERT: Statistical Anomaly Detected!***")
                print(
                    "Cause: Moving average shifted by "
                    f"{deviation:.2f}, exceeding threshold of {self.threshold}."
                )
                print(
                    f"Previous Average: {self.moving_average:.2f}, "
                    f"New Average: {new_moving_average:.2f}"
                )
                print("This suggests a potential model drift or a targeted attack.")
                print("----------------------------------------------------------\n")

        self.moving_average = new_moving_average
        print(
            f"Analyzed transaction {data_point['transaction_id']}. "
            f"Current Moving Average: {self.moving_average:.2f}"
        )


def parse_args(argv=None):
    """Parse command-line options for the finite Perseus run."""
    parser = argparse.ArgumentParser(
        description="Run the finite, simulation-only Perseus monitor."
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=DEFAULT_SAMPLES,
        help=f"Synthetic samples to process (default {DEFAULT_SAMPLES})",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL_SECONDS,
        help=f"Delay between samples in seconds (default {DEFAULT_INTERVAL_SECONDS:g})",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic random seed (default {DEFAULT_SEED})",
    )
    return parser.parse_args(argv)


def main(argv=None):
    """Run a bounded simulation and return a process exit code."""
    args = parse_args(argv)
    if args.samples <= 0 or args.interval < 0:
        print("--samples must be greater than zero and --interval must not be negative")
        return 2

    stop = StopRequested()

    def request_stop(signum, _frame):
        """Stop the simulation loop when a termination signal arrives."""
        stop.requested = True
        print(f"\nSignal {signum} received; stopping simulation...")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    print("Initializing Perseus Anomaly Detection Engine (SIMULATION ONLY)...")
    print(f"Processing {args.samples} synthetic samples with seed {args.seed}.")
    print("----------------------------------------------------------")

    engine = PerseusEngine()
    for data_point in simulate_data_stream(
        max_samples=args.samples,
        interval_seconds=args.interval,
        seed=args.seed,
        stop=stop,
    ):
        engine.analyze(data_point)

    print("Perseus simulation stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
