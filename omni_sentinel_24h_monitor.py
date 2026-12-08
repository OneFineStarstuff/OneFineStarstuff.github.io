#!/usr/bin/env python3
"""Omni-Sentinel Edition 2 bounded-evidence monitor.

This is a fictional simulation monitor. G-SRI inputs and TEE/TPM PCR status are
synthetic. WORM batch verification checks local simulation files and their
metadata only; it does not call AWS S3, prove Object Lock configuration, or
provide a FIPS-validated PQC signature.

The loop inventory is T1 G-SRI, T2 simulated PCR status, T3 WORM event append,
T4 local batch persistence, T5 local artifact-integrity verification, and T6
checkpoint logging. All intervals are seconds and use a monotonic clock.
"""

from __future__ import annotations

import glob
import json
import math
import os
import random
import signal
import sys
import time
from datetime import datetime, timezone
from typing import Any

from omni_sentinel_cli import PhaseState, TelemetrySnapshot
from pqc_worm_logger import PQCWORMLogger

MONITOR_INTERVAL = float(os.environ.get("MONITOR_INTERVAL", "1"))
CHECKPOINT_INTERVAL = float(os.environ.get("CHECKPOINT_INTERVAL", "60"))
BATCH_INTERVAL = float(os.environ.get("BATCH_INTERVAL", "300"))
VERIFY_INTERVAL = float(os.environ.get("VERIFY_INTERVAL", "300"))

G_SRI_THRESHOLD = float(os.environ.get("G_SRI_THRESHOLD", "85.0"))
G_SRI_ELEVATED = float(os.environ.get("G_SRI_ELEVATED", "70.0"))
PCR_COHERENCE_FLOOR = float(os.environ.get("PCR_COHERENCE_FLOOR", "99.6"))


def validate_interval_seconds(name: str, value: float) -> float:
    """Return a finite, positive interval or reject invalid configuration."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{name} interval_seconds must be a finite positive number")
    if not math.isfinite(float(value)) or float(value) <= 0:
        raise ValueError(f"{name} interval_seconds must be a finite positive number")
    return float(value)


class IntervalScheduler:
    """Monotonic, seconds-based scheduler independent of monitor sample rate."""

    def __init__(self, interval_seconds: float, start_time: float | None = None):
        self.interval_seconds = validate_interval_seconds("scheduler", interval_seconds)
        origin = time.monotonic() if start_time is None else float(start_time)
        if not math.isfinite(origin):
            raise ValueError("start_time must be finite")
        self.next_due = origin + self.interval_seconds

    def due(self, now: float | None = None) -> bool:
        """Return true once when the deadline has passed; skip missed intervals."""
        current = time.monotonic() if now is None else float(now)
        if not math.isfinite(current):
            raise ValueError("now must be finite")
        if current < self.next_due:
            return False
        missed = math.floor((current - self.next_due) / self.interval_seconds) + 1
        self.next_due += missed * self.interval_seconds
        return True


class AlertLevel:
    """GIEN simulation alert ladder."""

    GREEN = "GREEN"
    EL1 = "EL-1"
    ELEVATED = "ELEVATED"
    RED = "RED"


ALERT_RANK = {
    AlertLevel.GREEN: 0,
    AlertLevel.EL1: 1,
    AlertLevel.ELEVATED: 2,
    AlertLevel.RED: 3,
}


def resolve_worm_status(
    previous_status: bool | None,
    commit_succeeded: bool | None = None,
    verification_result: bool | None = None,
) -> bool | None:
    """Resolve the current local-WORM state without masking a failed new write."""
    if commit_succeeded is False:
        return False
    if verification_result is not None:
        return verification_result
    return previous_status


REMEDIATION_ACTIONS = {
    AlertLevel.GREEN: [
        "Continue simulated baseline monitoring; no intervention is indicated."
    ],
    AlertLevel.EL1: [
        "Record the early-warning event.",
        "Notify the designated duty owner.",
        "Increase sampling for the affected indicator where supported.",
    ],
    AlertLevel.ELEVATED: [
        "Open a supervisory incident record.",
        "Freeze the applicable promotion gate.",
        "Request human review and a scoped digital-twin replay.",
    ],
    AlertLevel.RED: [
        "Fail closed for the affected protected action.",
        "Request independent incident-command and human quorum review.",
        "Preserve the current local evidence bundle for investigation.",
    ],
}


class AlertingEngine:
    """Escalate immediately; de-escalate only after clean cycles and approval."""

    def __init__(self):
        self.level = AlertLevel.GREEN
        self.history: list[tuple[str, str, str]] = []
        self.clean_cycles = 0
        self.deescalation_acknowledged = False

    def acknowledge_deescalation(self) -> bool:
        """Record explicit human acknowledgement for a later downgrade."""
        self.deescalation_acknowledged = True
        return True

    def evaluate(
        self, g_sri: float, pcr_match: bool, worm_ok: bool | None
    ) -> tuple[str, str]:
        """Evaluate evidence and return the effective level and its reason."""
        if not pcr_match:
            desired = AlertLevel.RED
            reason = "SIMULATED_PCR_MATCH_FALSE"
        elif worm_ok is False:
            desired = AlertLevel.RED
            reason = "LOCAL_SIMULATION_WORM_ARTIFACT_INTEGRITY_FAILED"
        elif g_sri >= G_SRI_THRESHOLD:
            desired = AlertLevel.RED
            reason = (
                f"SIMULATED_G_SRI {g_sri:.2f} >= "
                f"intervention threshold {G_SRI_THRESHOLD}"
            )
        elif worm_ok is None:
            desired = AlertLevel.EL1
            reason = "LOCAL_SIMULATION_WORM_ARTIFACT_NOT_VERIFIED_YET"
        elif g_sri >= G_SRI_ELEVATED:
            desired = AlertLevel.ELEVATED
            reason = (
                f"SIMULATED_G_SRI {g_sri:.2f} >= elevated band " f"{G_SRI_ELEVATED}"
            )
        elif g_sri >= G_SRI_ELEVATED * 0.85:
            desired = AlertLevel.EL1
            reason = f"SIMULATED_G_SRI {g_sri:.2f} in early-warning band"
        else:
            desired = AlertLevel.GREEN
            reason = "SIMULATED_INDICATORS_WITHIN_CONFIGURED_BANDS"

        current_rank = ALERT_RANK[self.level]
        desired_rank = ALERT_RANK[desired]
        next_level = self.level

        if desired_rank > current_rank:
            # Escalation is immediate.
            next_level = desired
            self.clean_cycles = 0
            self.deescalation_acknowledged = False
        elif desired_rank < current_rank:
            self.clean_cycles += 1
            if self.clean_cycles >= 2 and self.deescalation_acknowledged:
                next_level = desired
                self.clean_cycles = 0
                self.deescalation_acknowledged = False
            else:
                reason = (
                    f"{reason}; downgrade pending "
                    f"(clean_cycles={self.clean_cycles}/2, "
                    f"acknowledged={self.deescalation_acknowledged})"
                )
        else:
            self.clean_cycles = 0
            self.deescalation_acknowledged = False

        if next_level != self.level:
            stamp = datetime.now(timezone.utc).isoformat()
            self.history.append((stamp, next_level, reason))
            for action in REMEDIATION_ACTIONS[next_level]:
                print(f"    [REMEDIATION-PLAN] {action}")
        self.level = next_level
        return self.level, reason


class GSRIEngine:
    """Calculate a simulation-only G-SRI score from randomised input channels."""

    def __init__(self):
        self.threshold = G_SRI_THRESHOLD

    def calculate(self, telemetry: TelemetrySnapshot) -> float:
        interconnectedness = random.uniform(0.1, 0.4)
        substitutability = random.uniform(0.1, 0.3)
        complexity = random.uniform(0.2, 0.5)
        concentration = random.uniform(0.1, 0.2)
        g_sri = 100 * (
            interconnectedness * 0.3
            + substitutability * 0.2
            + complexity * 0.4
            + concentration * 0.1
        )
        if telemetry.latency_ms > 500:
            g_sri += 10.0
        return round(max(0.0, min(g_sri, 100.0)), 4)


class HardwareAttestation:
    """Simulation-only PCR placeholder; this is not a TPM quote verifier."""

    def __init__(self, coherence_floor: float = PCR_COHERENCE_FLOOR):
        self.coherence_floor = validate_interval_seconds(
            "PCR_COHERENCE_FLOOR", coherence_floor
        )
        if self.coherence_floor > 100:
            raise ValueError("PCR_COHERENCE_FLOOR must be <= 100")
        self.evidence_state = "SIMULATED"

    def verify(self) -> bool:
        """Return the simulation placeholder; never claim a real PCR quote."""
        return True


class WORMObjectLockVerifier:
    """Verify local simulated WORM artifacts; no cloud Object Lock is queried."""

    REQUIRED_LOCK_MODE = "COMPLIANCE"
    REQUIRED_RETENTION = "10y"

    def __init__(self):
        self.last_verified_batch_id: str | None = None
        self.last_verification_status: bool | None = None
        self.evidence_state = "SIMULATED_LOCAL_ARTIFACT_CHECK"

    @staticmethod
    def _parse_timestamp(value: Any) -> datetime:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("batch timestamp is missing")
        normalised = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(normalised)
        if parsed.tzinfo is None:
            raise ValueError("batch timestamp must include a timezone")
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _load_candidate(path: str) -> tuple[datetime, dict[str, Any]]:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict):
            raise ValueError("batch payload must be a JSON object")
        return (
            WORMObjectLockVerifier._parse_timestamp(payload.get("timestamp")),
            payload,
        )

    def verify_latest(self) -> bool:
        """Verify the newest local artifact; absent expected evidence is failure."""
        import hashlib

        self.last_verified_batch_id = None
        self.last_verification_status = False
        candidates = glob.glob("worm_batch_*.json")
        if not candidates:
            print("[WORM-VERIFY] no local batch artifact is available")
            return False

        loaded: list[tuple[datetime, str, dict[str, Any]]] = []
        for path in candidates:
            try:
                timestamp, payload = self._load_candidate(path)
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                print(f"[WORM-VERIFY] invalid artifact metadata {path}: {exc}")
                return False
            batch_id = payload.get("batch_id")
            if not isinstance(batch_id, str) or not batch_id:
                print(f"[WORM-VERIFY] batch_id missing in {path}")
                return False
            loaded.append((timestamp, path, payload))

        timestamp, path, payload = max(
            loaded,
            key=lambda item: (item[0], str(item[2].get("batch_id", ""))),
        )
        del timestamp

        if payload.get("object_lock_mode") != self.REQUIRED_LOCK_MODE:
            print(f"[WORM-VERIFY] simulated lock mode is not COMPLIANCE in {path}")
            return False
        if payload.get("retention_period") != self.REQUIRED_RETENTION:
            print(f"[WORM-VERIFY] simulated retention is not 10y in {path}")
            return False
        if payload.get("storage_mode") != "local_simulation":
            print(
                f"[WORM-VERIFY] storage mode is not marked local_simulation in {path}"
            )
            return False
        if payload.get("evidence_state") != "SIMULATED":
            print(f"[WORM-VERIFY] evidence state is not SIMULATED in {path}")
            return False
        if payload.get("object_lock_metadata_simulated") is not True:
            print(f"[WORM-VERIFY] simulated Object Lock marker missing in {path}")
            return False
        if payload.get("digest_semantics") != (
            "SHA384_CANONICAL_BATCH_DIGEST_NOT_A_MERKLE_TREE"
        ):
            print(f"[WORM-VERIFY] digest semantics missing or unknown in {path}")
            return False
        if payload.get("digest_semantics") != (
            "SHA384_CANONICAL_BATCH_DIGEST_NOT_A_MERKLE_TREE"
        ):
            print(f"[WORM-VERIFY] digest semantics are missing or unknown in {path}")
            return False

        data = payload.get("data")
        if not isinstance(data, list):
            print(f"[WORM-VERIFY] batch data is not a JSON array in {path}")
            return False
        recomputed = hashlib.sha384(
            json.dumps(data, sort_keys=True).encode()
        ).hexdigest()
        if recomputed != payload.get("merkle_root"):
            print(f"[WORM-VERIFY] local artifact digest mismatch in {path}")
            return False

        self.last_verified_batch_id = payload["batch_id"]
        self.last_verification_status = True
        print(
            f"[WORM-VERIFY] local simulation artifact {path} is internally "
            f"consistent; batch={self.last_verified_batch_id}"
        )
        return True


def _validate_configuration() -> None:
    validate_interval_seconds("MONITOR_INTERVAL", MONITOR_INTERVAL)
    validate_interval_seconds("CHECKPOINT_INTERVAL", CHECKPOINT_INTERVAL)
    validate_interval_seconds("BATCH_INTERVAL", BATCH_INTERVAL)
    validate_interval_seconds("VERIFY_INTERVAL", VERIFY_INTERVAL)
    for name, value in (
        ("G_SRI_THRESHOLD", G_SRI_THRESHOLD),
        ("G_SRI_ELEVATED", G_SRI_ELEVATED),
    ):
        if not math.isfinite(value) or not 0 <= value <= 100:
            raise ValueError(f"{name} must be finite and between 0 and 100")
    if G_SRI_ELEVATED > G_SRI_THRESHOLD:
        raise ValueError("G_SRI_ELEVATED must not exceed G_SRI_THRESHOLD")


def main() -> int:
    """Run the Edition 2 simulation monitor with seconds-based schedules."""
    _validate_configuration()
    print("Starting Omni-Sentinel monitor — Edition 2 (SIMULATION)")
    print(f"Start Time: {datetime.now(timezone.utc).isoformat()}")
    print(
        f"Intervals in seconds: sample={MONITOR_INTERVAL:g}, "
        f"checkpoint={CHECKPOINT_INTERVAL:g}, "
        f"batch={BATCH_INTERVAL:g}, verify={VERIFY_INTERVAL:g}"
    )
    print(
        "Evidence boundary: randomised G-SRI, simulated PCR, local WORM files; "
        "no live S3 or hardware verifier is connected."
    )

    worm_logger = PQCWORMLogger(batch_size_threshold=0)
    gsri_engine = GSRIEngine()
    attestation = HardwareAttestation()
    alerting = AlertingEngine()
    verifier = WORMObjectLockVerifier()

    started = time.monotonic()
    checkpoint_schedule = IntervalScheduler(CHECKPOINT_INTERVAL, started)
    batch_schedule = IntervalScheduler(BATCH_INTERVAL, started)
    verify_schedule = IntervalScheduler(VERIFY_INTERVAL, started)
    stop_requested = False

    previous_sigterm_handler = signal.getsignal(signal.SIGTERM)

    def _request_stop(signum, _frame):
        nonlocal stop_requested
        stop_requested = True
        print(f"[SHUTDOWN] received signal {signum}; flushing pending local batch")

    signal.signal(signal.SIGTERM, _request_stop)
    iteration = 0

    try:
        while not stop_requested:
            timestamp = datetime.now(timezone.utc)
            now = time.monotonic()
            attested = attestation.verify()

            telemetry = TelemetrySnapshot(
                timestamp=timestamp.timestamp(),
                alignment_resonance=0.85 + random.random() * 0.1,
                shannon_routing_entropy=2.5 + random.random() * 0.5,
                ingress_token_entropy_density=4.0 + random.random() * 0.5,
                demographic_parity_gap=random.random() * 0.04,
                cpu_percent=random.uniform(10, 80),
                memory_available_gb=random.uniform(8, 64),
                latency_ms=random.uniform(10, 600),
                latency_blocks=0,
                region="SIMULATED_REGION",
                phase=PhaseState.MONITORING.value,
            )
            telemetry.latency_blocks = int(telemetry.latency_ms / 20)
            g_sri = gsri_engine.calculate(telemetry)

            commit_succeeded = None
            if batch_schedule.due(now):
                pending = getattr(worm_logger, "batch", [])
                if pending:
                    commit_succeeded = worm_logger.commit_batch()
                    if not commit_succeeded:
                        verifier.last_verification_status = False
                        print("[WORM-COMMIT] local simulated batch write failed")

            verification_result = None
            if verify_schedule.due(now):
                verification_result = verifier.verify_latest()

            worm_ok = resolve_worm_status(
                previous_status=verifier.last_verification_status,
                commit_succeeded=commit_succeeded,
                verification_result=verification_result,
            )

            level, reason = alerting.evaluate(g_sri, attested, worm_ok)
            status = {
                "timestamp": timestamp.isoformat(),
                "evidence_state": "SIMULATED",
                "g_sri": g_sri,
                "g_sri_status": (
                    "SIMULATED_WITHIN_THRESHOLDS"
                    if g_sri < gsri_engine.threshold
                    else "SIMULATED_THRESHOLD_EXCEEDED"
                ),
                "alert_level": level,
                "alert_reason": reason,
                "attestation": "SIMULATED",
                "pcr_match": attested,
                "worm_storage_mode": "local_simulation",
                "worm_artifact_integrity_verified": worm_ok,
                "remediation_actions": REMEDIATION_ACTIONS[level],
                "telemetry": telemetry.to_dict(),
            }

            if checkpoint_schedule.due(now):
                print(
                    f"[CHECKPOINT] {timestamp.isoformat()} G-SRI={g_sri} "
                    f"PCR_MATCH={attested} (SIMULATED) alert={level}"
                )

            append_result = worm_logger.add_entry(status)
            if append_result is False:
                level, reason = alerting.evaluate(g_sri, attested, False)
                print(f"[ALERT] local batch append failed: {reason}")

            if level == AlertLevel.RED:
                # Best-effort evidence preservation; never label it cloud WORM.
                pending = getattr(worm_logger, "batch", [])
                if pending:
                    worm_logger.commit_batch()
                return 2

            iteration += 1
            time.sleep(MONITOR_INTERVAL)

        return 0
    except KeyboardInterrupt:
        print("[SHUTDOWN] keyboard interrupt; flushing pending local batch")
        pending = getattr(worm_logger, "batch", [])
        if pending and not worm_logger.commit_batch():
            return 1
        return 0
    except Exception as exc:  # Monitor process boundary: record then stop.
        print(f"[FATAL] monitor stopped: {exc}")
        pending = getattr(worm_logger, "batch", [])
        if pending:
            worm_logger.commit_batch()
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm_handler)


if __name__ == "__main__":
    sys.exit(main())
