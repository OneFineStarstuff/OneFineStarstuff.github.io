"""Simulation-only Supervisory Control Plane policy monitor."""

import argparse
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
    """Generate a bounded synthetic policy stream; never live telemetry."""
    if max_samples <= 0:
        raise ValueError("max_samples must be greater than zero")
    if interval_seconds < 0:
        raise ValueError("interval_seconds must not be negative")

    rng = random.Random(seed)
    for _ in range(max_samples):
        if stop is not None and stop.requested:
            break
        yield {
            "transaction_id": rng.randint(10000, 99999),
            "model_score": rng.uniform(0.0, 1.0),
            "protected_attribute_group": rng.choice(["A", "B", "C"]),
        }
        if interval_seconds:
            time.sleep(interval_seconds)


def parse_args(argv=None):
    """Parse command-line options for the finite SCP run."""
    parser = argparse.ArgumentParser(
        description="Run the finite, simulation-only SCP monitor."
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

    print("Initializing Supervisory Control Plane Monitor (SIMULATION ONLY)...")
    print("Policy: Alert if model_score > 0.95 for any transaction.")
    print(f"Processing {args.samples} synthetic samples with seed {args.seed}.")
    print("----------------------------------------------------------")

    for data_point in simulate_data_stream(
        max_samples=args.samples,
        interval_seconds=args.interval,
        seed=args.seed,
        stop=stop,
    ):
        print(
            f"Checking transaction {data_point['transaction_id']}: "
            f"Score = {data_point['model_score']:.2f}"
        )
        if data_point["model_score"] > 0.95:
            print("\n***POLICY VIOLATION ALERT!***")
            print(f"Transaction {data_point['transaction_id']} triggered an alert.")
            print("Escalating to Human-in-the-Loop (SIMULATION ONLY).")
            print("----------------------------------------------------------\n")

    print("SCP simulation stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
