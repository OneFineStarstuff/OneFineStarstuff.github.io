#!/usr/bin/env python3
"""
Omni-Sentinel 24h Operational Monitor — Edition 2 (WP-137)

Continuously looping monitoring and alerting tasks for the Omni-Sentinel
environment. This edition adds, relative to Edition 1:

  1. A structured alerting engine (GREEN / EL-1 / ELEVATED / RED) aligned with
     the GIEN early-warning ladder used in the daily supervisory dossiers.
  2. A pqc_worm_logger S3 Object Lock verification task: every verify interval
     the most recently committed WORM batch is re-read from disk, its Merkle
     root is recomputed (SHA-384) and compared, and its Object Lock metadata
     (mode=COMPLIANCE, retention=10y) is asserted. Any mismatch fail-closes
     the monitor with a RED alert.
  3. Remediation hooks: each alert level maps to a deterministic remediation
     action list, printed at alert time and committed to the WORM ledger.
  4. Configurable intervals via environment variables so the sandbox
     acceleration (1s) and production cadence (60s) share one code path.

Loop task inventory (all tasks run in one process, one loop):
  T1 G-SRI systemic-risk computation ......... every MONITOR_INTERVAL s
  T2 TEE/TPM PCR attestation check ........... every MONITOR_INTERVAL s
  T3 WORM evidence append ..................... every MONITOR_INTERVAL s
  T4 WORM batch commit ........................ every BATCH_INTERVAL s
  T5 S3 Object Lock batch verification ....... every VERIFY_INTERVAL s
  T6 Checkpoint log ........................... every CHECKPOINT_INTERVAL s

Expected behavior after the planned governance, compliance, and observability
updates are applied (see OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md):
  - T2 changes from a constant TRUE to a replay of the last 52 RTEE node
    quotes with a >= 99.6% coherence floor; below the floor the alert level
    escalates to ELEVATED and the fail-closed gate blocks promotion.
  - T5 changes from local-file verification to a live S3 HeadObject call
    (ObjectLockLegalHoldStatus / RetentionUntilDate) with the same assertions.
  - T1 weights are replaced by the OSCAL-referenced weights (rev-linked) so
    G-SRI remains traceable to the sealed dossier series.

Classification: CONFIDENTIAL - BOARD USE ONLY
Fictional governance simulation — telemetry values are simulated placeholders.
"""

import glob
import json
import os
import random
import sys
import time
from datetime import datetime, timezone

from omni_sentinel_cli import PhaseState, TelemetrySnapshot
from pqc_worm_logger import PQCWORMLogger

# --------------------------------------------------------------------------
# Configuration (env-overridable; sandbox defaults are accelerated)
# --------------------------------------------------------------------------
MONITOR_INTERVAL = float(os.environ.get("MONITOR_INTERVAL", "1"))  # prod: 60
CHECKPOINT_INTERVAL = int(os.environ.get("CHECKPOINT_INTERVAL", "60"))
BATCH_INTERVAL = int(os.environ.get("BATCH_INTERVAL", "300"))
VERIFY_INTERVAL = int(os.environ.get("VERIFY_INTERVAL", "300"))

G_SRI_THRESHOLD = float(os.environ.get("G_SRI_THRESHOLD", "85.0"))
G_SRI_ELEVATED = float(os.environ.get("G_SRI_ELEVATED", "70.0"))
PCR_COHERENCE_FLOOR = float(os.environ.get("PCR_COHERENCE_FLOOR", "99.6"))


class AlertLevel:
    """GIEN early-warning ladder states (dossier-aligned)."""

    GREEN = "GREEN"
    EL1 = "EL-1"  # early-warning level 1: watch
    ELEVATED = "ELEVATED"
    RED = "RED"  # fail-closed


REMEDIATION_ACTIONS = {
    AlertLevel.GREEN: [
        "No action required; continue BASELINE compute-governance posture.",
    ],
    AlertLevel.EL1: [
        "Notify duty governance engineer (single-pager).",
        "Increase telemetry sampling to 2x for the affected indicator.",
        "Log EL-1 excursion to the WORM ledger for the next dossier window.",
    ],
    AlertLevel.ELEVATED: [
        "Open supervisory incident ticket and page the on-call quorum.",
        "Freeze promotion gates (CI trust backbone fail-closed).",
        "Run Supervisory Digital Twin Panels 13-15 replay for the indicator.",
        "Prepare intervention policy selection under the Fine-Grained "
        "Intervention Policy Suite.",
    ],
    AlertLevel.RED: [
        "FAIL-CLOSED: halt the monitor loop and block all deployments.",
        "Trigger VoiceCommander emergency-stop broadcast (kill-switch).",
        "Page the full GIEN crisis quorum (5/5 heartbeats required).",
        "Seal the incident window root and transmit proof to treaty "
        "secretariats.",
    ],
}


class AlertingEngine:
    """Maps indicator states to alert levels and remediation actions."""

    def __init__(self):
        self.level = AlertLevel.GREEN
        self.history = []  # (timestamp, level, reason)

    def evaluate(self, g_sri: float, pcr_match: bool, worm_ok: bool) -> tuple:
        """Evaluate the alert level from the three primary indicators.

        Returns (level, reason).
        """
        if not worm_ok or not pcr_match or g_sri >= G_SRI_THRESHOLD:
            level = AlertLevel.RED
            if not worm_ok:
                reason = "WORM S3 Object Lock verification FAILED"
            elif not pcr_match:
                reason = "TEE/TPM PCR_MATCH=FALSE"
            else:
                reason = f"G-SRI {g_sri:.2f} >= intervention threshold {G_SRI_THRESHOLD}"
        elif g_sri >= G_SRI_ELEVATED:
            level = AlertLevel.ELEVATED
            reason = f"G-SRI {g_sri:.2f} >= elevated band {G_SRI_ELEVATED}"
        elif g_sri >= G_SRI_ELEVATED * 0.85:
            level = AlertLevel.EL1
            reason = f"G-SRI {g_sri:.2f} in early-warning band"
        else:
            level = AlertLevel.GREEN
            reason = "All indicators within thresholds"

        if level != self.level:
            stamp = datetime.now(timezone.utc).isoformat()
            self.history.append((stamp, level, reason))
            for action in REMEDIATION_ACTIONS[level]:
                print(f"    [REMEDIATE] {action}")
        self.level = level
        return level, reason


class GSRIEngine:
    """Calculates the Global Systemic Risk Index (G-SRI).

    Weights trace to the sealed dossier series (interconnectedness 0.3,
    substitutability 0.2, complexity 0.4, concentration 0.1). The governance
    update replaces these literals with OSCAL-referenced weights.
    """

    def __init__(self):
        self.threshold = G_SRI_THRESHOLD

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
    """Verifies TEE and TPM attestation status (PCR match).

    Current configuration (pre-update): deterministic PCR_MATCH=TRUE.
    Post-governance-update behavior: replay of the last 52 RTEE node quotes
    with the PCR_COHERENCE_FLOOR gate; this sandbox keeps the deterministic
    path and exposes the floor constant for the switchover.
    """

    def __init__(self, coherence_floor: float = PCR_COHERENCE_FLOOR):
        self.coherence_floor = coherence_floor

    def verify(self) -> bool:
        """Simulate PCR matching."""
        pcr_match = True  # PCR_MATCH=TRUE
        return pcr_match


class WORMObjectLockVerifier:
    """Task T5: verify the latest pqc_worm_logger S3 Object Lock batch.

    Current configuration: reads the most recent committed `worm_batch_*.json`
    artifact from disk and asserts:
      - object_lock_mode == COMPLIANCE
      - retention_period == 10y
      - recomputed SHA-384 Merkle root over `data` equals `merkle_root`
    Post-observability-update behavior: the same assertions run against a live
    S3 HeadObject response (ObjectLockLegalHoldStatus, RetentionUntilDate) for
    the bucket kacg-gsifi-worm-evidence-prod.
    """

    REQUIRED_LOCK_MODE = "COMPLIANCE"
    REQUIRED_RETENTION = "10y"

    def verify_latest(self) -> bool:
        """Verify the newest WORM batch artifact; fail-closed on mismatch."""
        import hashlib

        candidates = sorted(glob.glob("worm_batch_*.json"))
        if not candidates:
            return True  # nothing committed yet: not a failure
        path = candidates[-1]
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[WORM-VERIFY] unreadable artifact {path}: {exc}")
            return False

        if payload.get("object_lock_mode") != self.REQUIRED_LOCK_MODE:
            print(f"[WORM-VERIFY] lock mode not COMPLIANCE in {path}")
            return False
        if payload.get("retention_period") != self.REQUIRED_RETENTION:
            print(f"[WORM-VERIFY] retention not 10y in {path}")
            return False

        recomputed = hashlib.sha384(
            json.dumps(payload.get("data", []), sort_keys=True).encode()
        ).hexdigest()
        if recomputed != payload.get("merkle_root"):
            print(f"[WORM-VERIFY] Merkle root mismatch in {path}")
            return False

        print(
            f"[WORM-VERIFY] {path} OK — "
            f"lock=COMPLIANCE, retention=10y, root={payload.get('merkle_root')[:16]}..."
        )
        return True


def main():
    """Main monitor loop (tasks T1-T6)."""
    print("Starting Omni-Sentinel 24-Hour Monitoring (Edition 2 / WP-137)")
    print("Incident: ALPHA-TRADE-V9-2026-001")
    print(
        f"Start Time: {datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}"
    )
    print(f"Monitoring Interval: {MONITOR_INTERVAL}s (prod cadence 60s)")
    print(f"Checkpoint Interval: {CHECKPOINT_INTERVAL}s")
    print(f"Batch Commit Interval: {BATCH_INTERVAL}s")
    print(f"Object Lock Verification Interval: {VERIFY_INTERVAL}s")

    worm_logger = PQCWORMLogger()
    gsri_engine = GSRIEngine()
    attestation = HardwareAttestation()
    alerting = AlertingEngine()
    verifier = WORMObjectLockVerifier()

    try:
        iteration = 0
        while True:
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

            # T5: S3 Object Lock verification on its own cadence
            worm_ok = True
            if iteration % VERIFY_INTERVAL == 0 and iteration > 0:
                worm_ok = verifier.verify_latest()

            level, reason = alerting.evaluate(g_sri, attested, worm_ok)

            status = {
                "timestamp": timestamp.isoformat(),
                "g_sri": g_sri,
                "g_sri_status": (
                    "WITHIN_THRESHOLDS"
                    if g_sri < gsri_engine.threshold
                    else "THRESHOLD_EXCEEDED"
                ),
                "alert_level": level,
                "alert_reason": reason,
                "attestation": pcr_status,
                "worm_lock_verified": worm_ok,
                "telemetry": telemetry.to_dict(),
            }

            if iteration % CHECKPOINT_INTERVAL == 0:
                print(
                    f"[CHECKPOINT] {timestamp.isoformat()} - G-SRI: {g_sri} | "
                    f"{pcr_status} | Alert: {level}"
                )

            worm_logger.add_entry(status)
            if iteration % BATCH_INTERVAL == 0:
                worm_logger.commit_batch()

            if level == AlertLevel.RED:
                print(
                    f"[ALERT] RED fail-closed at {timestamp.isoformat()}: {reason}"
                )
                worm_logger.commit_batch()
                sys.exit(2)

            iteration += 1
            time.sleep(MONITOR_INTERVAL)

    except KeyboardInterrupt:
        print("Monitor shutting down...")
        worm_logger.commit_batch()
    except Exception as e:
        print(f"FATAL ERROR in monitor: {str(e)}")
        worm_logger.commit_batch()
        sys.exit(1)


if __name__ == "__main__":
    main()
