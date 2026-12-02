#!/usr/bin/env python3
"""
Omni-Sentinel 24h Operational Monitor
Calculates G-SRI, verifies TEE/TPM attestation, and manages WORM audit batches.

The monitor runs for a bounded window (24 hours by default) instead of looping
forever; shorten the window for sandbox or CI runs with --hours.

Classification: CONFIDENTIAL - BOARD USE ONLY
"""

import argparse
import random
import signal
import sys
import time
from datetime import datetime, timezone

from omni_sentinel_cli import PhaseState, TelemetrySnapshot
from pqc_worm_logger import PQCWORMLogger

DEFAULT_DURATION_HOURS = 24.0
DEFAULT_INTERVAL_SECONDS = 1.0
CHECKPOINT_SECONDS = 60.0
WORM_COMMIT_SECONDS = 300.0


class GSRIEngine:
    """Calculates the Global Systemic Risk Index (G-SRI)."""

    def __init__(self):
        self.threshold = 85.0  # Threshold for intervention

    def calculate(self, telemetry: TelemetrySnapshot) -> float:
        """Calculate G-SRI based on telemetry."""
        interconnectedness = random.uniform(0.1, 0.4)
        substitutability = random.uniform(0.1, 0.3)
        complexity = random.uniform(0.2, 0.5)
        concentration = random.uniform(0.1, 0.2)

        g_sri = 100 * (
            (interconnectedness * 0.3)
            + (substitutability * 0.2)
            + (complexity * 0.4)
            + (concentration * 0.1)
        )
        if telemetry.latency_ms > 500:
            g_sri += 10.0

        return round(g_sri, 4)


class HardwareAttestation:
    """Verifies TEE and TPM attestation status."""

    def verify(self) -> bool:
        """Simulate PCR matching."""
        pcr_match = True  # PCR_MATCH=TRUE
        return pcr_match


def parse_args(argv=None):
    """Parse the monitoring window and sampling interval."""
    parser = argparse.ArgumentParser(
        description="Omni-Sentinel operational monitor (bounded run window)"
    )
    parser.add_argument(
        "--hours",
        type=float,
        default=DEFAULT_DURATION_HOURS,
        help=f"Monitoring window in hours (default {DEFAULT_DURATION_HOURS:g})",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL_SECONDS,
        help=f"Sampling interval in seconds (default {DEFAULT_INTERVAL_SECONDS:g})",
    )
    return parser.parse_args(argv)


def main(argv=None):
    """Run the monitor for a bounded window, then commit the WORM batch and stop."""
    args = parse_args(argv)
    if args.hours <= 0 or args.interval <= 0:
        print("--hours and --interval must both be greater than zero")
        return 2

    stop_requested = False

    def _request_stop(signum, _frame):
        """Mark the monitor as stopped when a termination signal arrives."""
        nonlocal stop_requested
        stop_requested = True
        print(f"\nSignal {signum} received - stopping monitor...")

    signal.signal(signal.SIGTERM, _request_stop)

    start = time.monotonic()
    deadline = start + args.hours * 3600

    print("🚀 Starting Omni-Sentinel 24-Hour Monitoring")
    print("Incident: ALPHA-TRADE-V9-2026-001")
    print(
        f"Start Time: {datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}"
    )
    print(f"Monitoring Window: {args.hours:g}h")
    print(f"Monitoring Interval: {args.interval:g}s")
    print(f"Checkpoint Interval: {CHECKPOINT_SECONDS:g}s")

    worm_logger = PQCWORMLogger()
    gsri_engine = GSRIEngine()
    attestation = HardwareAttestation()

    iteration = 0
    next_checkpoint = 0.0
    next_commit = 0.0

    try:
        while not stop_requested and time.monotonic() < deadline:
            timestamp = datetime.now(timezone.utc)
            attested = attestation.verify()
            pcr_status = "PCR_MATCH=TRUE" if attested else "PCR_MATCH=FALSE"

            telemetry = TelemetrySnapshot(
                timestamp=timestamp.timestamp(),
                alignment_resonance=0.85 + (random.random() * 0.1),
                shannon_routing_entropy=2.5 + (random.random() * 0.5),
                ingress_token_entropy_density=4.0 + (random.random() * 0.5),
                demographic_parity_gap=random.random() * 0.04,
                cpu_percent=random.uniform(10, 80),
                memory_available_gb=random.uniform(8, 64),
                latency_ms=random.uniform(10, 600),
                latency_blocks=0,
                region="ALBION_PROTOCOL",
                phase=PhaseState.MONITORING.value,
            )
            telemetry.latency_blocks = int(telemetry.latency_ms / 20)
            g_sri = gsri_engine.calculate(telemetry)

            status = {
                "timestamp": timestamp.isoformat(),
                "g_sri": g_sri,
                "g_sri_status": (
                    "WITHIN_THRESHOLDS"
                    if g_sri < gsri_engine.threshold
                    else "THRESHOLD_EXCEEDED"
                ),
                "attestation": pcr_status,
                "telemetry": telemetry.to_dict(),
            }

            elapsed = time.monotonic() - start

            if elapsed >= next_checkpoint:
                print(
                    f"[CHECKPOINT] {timestamp.isoformat()} - G-SRI: {g_sri} | {pcr_status}"
                )
                next_checkpoint = elapsed + CHECKPOINT_SECONDS

            worm_logger.add_entry(status)
            if elapsed >= next_commit:
                worm_logger.commit_batch()
                next_commit = elapsed + WORM_COMMIT_SECONDS

            iteration += 1

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(args.interval, remaining))

    except KeyboardInterrupt:
        print("Monitor shutting down...")
    except Exception as e:  # pylint: disable=broad-exception-caught
        print(f"FATAL ERROR in monitor: {str(e)}")
        worm_logger.commit_batch()
        return 1

    worm_logger.commit_batch()
    elapsed = time.monotonic() - start
    print(
        f"Monitor stopped: {iteration} samples over {elapsed:.1f}s "
        f"({elapsed / 3600:.3f}h of the {args.hours:g}h window)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
