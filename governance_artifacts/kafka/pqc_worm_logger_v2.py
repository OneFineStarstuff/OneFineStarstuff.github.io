#!/usr/bin/env python3
"""
Local PQC evidence-signing test harness — ML-DSA-65 / FIPS 204.

This module is deliberately limited to an in-memory software test. It does not
connect to Kafka, S3, or any object-lock service. The retention object is
descriptive metadata only; it is included in the signed payload so that changes
to that metadata are detectable by this local verifier.

This code does not establish persistent identity, HSM/KMS key custody, FIPS 140
module validation, hybrid Ed25519 + ML-DSA signatures, SLH-DSA root anchoring,
ML-KEM transport key establishment, external trusted timestamps, or WORM
retention enforcement. Passing its tests is not production or regulatory
assurance evidence for those controls.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from dilithium_py.ml_dsa import ML_DSA_65

ALG = "ML-DSA-65"  # FIPS 204 algorithm; library/module validation is not asserted.
RETENTION_YEARS = 7


def _canon(obj: Any) -> bytes:
    """Deterministic JSON encoding for the constrained local test payload."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclass
class CommittedBatch:
    batch_id: str
    timestamp: str
    entries: list[dict]
    prev_batch_hash: str
    payload_hash: str
    signature_hex: str
    retention: dict

    def to_dict(self) -> dict:
        """Return a serializable test record; this is not a WORM receipt."""
        return {
            "batch_id": self.batch_id,
            "timestamp": self.timestamp,
            "entries": self.entries,
            "prev_batch_hash": self.prev_batch_hash,
            "payload_hash": self.payload_hash,
            "signature_alg": ALG,
            "signature_hex": self.signature_hex,
            "retention": self.retention,
        }


@dataclass
class PQCWormLoggerV2:
    """In-memory ML-DSA signing harness with a signed retention-metadata field."""

    bucket: str = "local-test-only-not-an-s3-bucket"
    batch_size_threshold: int = 10
    _pk: bytes = field(default=None, repr=False)
    _sk: bytes = field(default=None, repr=False)
    _pending: list[dict] = field(default_factory=list, repr=False)
    _chain: list[CommittedBatch] = field(default_factory=list, repr=False)
    _genesis: str = "sha256:" + "0" * 64

    def __post_init__(self):
        if self._pk is None or self._sk is None:
            self._pk, self._sk = ML_DSA_65.keygen()

    @property
    def public_key_fingerprint(self) -> str:
        return _sha256(self._pk)

    def add_entry(self, entry: dict) -> CommittedBatch | None:
        self._pending.append(entry)
        if len(self._pending) >= self.batch_size_threshold:
            return self.commit_batch()
        return None

    def commit_batch(self) -> CommittedBatch | None:
        if not self._pending:
            return None

        entries = self._pending
        self._pending = []
        previous_hash = self._chain[-1].payload_hash if self._chain else self._genesis
        timestamp = datetime.now(timezone.utc).isoformat()
        batch_id = hashlib.sha256(
            f"{timestamp}{len(self._chain)}".encode("utf-8")
        ).hexdigest()[:16]

        retention_until = (
            datetime.now(timezone.utc) + timedelta(days=365 * RETENTION_YEARS)
        ).isoformat()
        retention = {
            "mode_label": "COMPLIANCE",
            "retain_until": retention_until,
            "legal_hold_label": False,
            "bucket_label": self.bucket,
            "enforcement": "not_implemented",
            "storage": "in_memory_metadata_only",
        }

        # Bind entries, chain linkage, and all descriptive retention metadata.
        payload = {
            "batch_id": batch_id,
            "timestamp": timestamp,
            "entries": entries,
            "prev_batch_hash": previous_hash,
            "retention": retention,
        }
        payload_bytes = _canon(payload)
        payload_hash = _sha256(payload_bytes)
        signature = ML_DSA_65.sign(self._sk, payload_bytes)

        batch = CommittedBatch(
            batch_id=batch_id,
            timestamp=timestamp,
            entries=entries,
            prev_batch_hash=previous_hash,
            payload_hash=payload_hash,
            signature_hex=signature.hex(),
            retention=retention,
        )
        self._chain.append(batch)
        return batch

    def verify_chain(self) -> dict:
        """Verify local payload hashes, signatures, and batch-chain linkage."""
        errors: list[str] = []
        previous_hash = self._genesis

        for index, batch in enumerate(self._chain):
            if batch.prev_batch_hash != previous_hash:
                errors.append(
                    f"batch[{index}] {batch.batch_id}: broken hash chain link"
                )

            payload = {
                "batch_id": batch.batch_id,
                "timestamp": batch.timestamp,
                "entries": batch.entries,
                "prev_batch_hash": batch.prev_batch_hash,
                "retention": batch.retention,
            }
            payload_bytes = _canon(payload)

            if _sha256(payload_bytes) != batch.payload_hash:
                errors.append(
                    f"batch[{index}] {batch.batch_id}: signed payload hash mismatch "
                    "(entries or retention metadata may have changed)"
                )

            try:
                signature_valid = ML_DSA_65.verify(
                    self._pk, payload_bytes, bytes.fromhex(batch.signature_hex)
                )
            except (TypeError, ValueError):
                signature_valid = False

            if not signature_valid:
                errors.append(
                    f"batch[{index}] {batch.batch_id}: ML-DSA signature INVALID "
                    "for the signed payload and retention metadata"
                )

            previous_hash = batch.payload_hash

        return {
            "alg": ALG,
            "public_key_fingerprint": self.public_key_fingerprint,
            "batches": len(self._chain),
            "verification_scope": "local_in_memory_software_only",
            "persistence": "in_memory_only",
            "worm_enforcement": "not_implemented",
            "status": "VERIFIED" if not errors else "FAILED",
            "errors": errors,
        }


def _demo() -> int:
    log = PQCWormLoggerV2(batch_size_threshold=3)
    for index in range(7):
        log.add_entry(
            {
                "event_id": f"evt-{index:03d}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "control_id": "cry-02",
                "decision": ["allow", "deny", "escalate"][index % 3],
            }
        )
    log.commit_batch()

    report = log.verify_chain()
    print("Local PQC test harness —", ALG)
    print(f"  public key fingerprint : {report['public_key_fingerprint'][:23]}...")
    print(f"  committed batches      : {report['batches']}")
    print(f"  verification scope     : {report['verification_scope']}")
    print(f"  persistence            : {report['persistence']}")
    print(f"  WORM enforcement       : {report['worm_enforcement']}")
    print(f"  chain verification     : {report['status']}")
    assert report["status"] == "VERIFIED", report

    # Confirm that both event changes and retention metadata changes are caught.
    log._chain[0].entries[0]["decision"] = "TAMPERED"
    tampered = log.verify_chain()
    print(
        f"  after entry tamper     : {tampered['status']} "
        f"({len(tampered['errors'])} error(s))"
    )
    assert tampered["status"] == "FAILED", "entry tampering went undetected!"

    log._chain[0].entries[0]["decision"] = ["allow", "deny", "escalate"][0]
    log._chain[0].retention["retain_until"] = "2000-01-01T00:00:00+00:00"
    retention_tampered = log.verify_chain()
    print(f"  after retention tamper : {retention_tampered['status']}")
    assert retention_tampered["status"] == "FAILED", (
        "retention metadata tampering went undetected!"
    )
    print("  RESULT: local ML-DSA signature/hash checks detect payload tampering")
    return 0


if __name__ == "__main__":
    raise SystemExit(_demo())
