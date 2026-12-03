#!/usr/bin/env python3
"""Local simulation logger for Omni-Sentinel audit evidence.

This module does not write to S3, configure Object Lock, or create a PQC
signature. It writes local JSON artifacts with simulated lock metadata and a
demo HMAC-SHA512 integrity tag. Do not treat its output as production WORM,
FIPS-validated cryptography, or regulatory evidence.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class PQCWORMLogger:
    """Write local simulation batches while preserving an explicit trust label."""

    def __init__(
        self,
        bucket: str = "kacg-gsifi-worm-evidence-prod",
        batch_size_threshold: int = 10,
    ) -> None:
        if not isinstance(batch_size_threshold, int) or batch_size_threshold < 0:
            raise ValueError("batch_size_threshold must be a non-negative integer")
        self.bucket = bucket
        self.batch: list[dict[str, Any]] = []
        # Zero disables count-based auto-commit so callers can use a time schedule.
        self.batch_size_threshold = batch_size_threshold
        self.hmac_key = os.environ.get(
            "OMNI_SENTINEL_HMAC_KEY", "demo-only-not-a-production-secret"
        )

    def add_entry(self, entry: dict[str, Any]) -> bool:
        """Append a simulation event; return False only if an auto-commit fails."""
        if not isinstance(entry, dict):
            raise TypeError("entry must be a dictionary")
        self.batch.append(entry)
        if (
            self.batch_size_threshold > 0
            and len(self.batch) >= self.batch_size_threshold
        ):
            return self.commit_batch()
        return True

    def commit_batch(self) -> bool:
        """Atomically write a local simulation artifact, not a cloud WORM object."""
        if not self.batch:
            return False

        timestamp = datetime.now(timezone.utc).isoformat()
        batch_id = hashlib.sha256(
            f"{timestamp}:{time.time_ns()}".encode("utf-8")
        ).hexdigest()[:16]
        data = list(self.batch)
        canonical_data = json.dumps(data, sort_keys=True)
        batch_digest = hashlib.sha384(canonical_data.encode("utf-8")).hexdigest()
        demo_signature = hmac.new(
            self.hmac_key.encode("utf-8"),
            batch_digest.encode("ascii"),
            hashlib.sha512,
        ).hexdigest()

        payload = {
            "batch_id": batch_id,
            "timestamp": timestamp,
            "evidence_state": "SIMULATED",
            "storage_mode": "local_simulation",
            "object_lock_metadata_simulated": True,
            "bucket_label": self.bucket,
            "object_lock_mode": "COMPLIANCE",
            "retention_period": "10y",
            "entries_count": len(data),
            # Legacy field name retained for fixture compatibility. This is a
            # canonical batch digest, not a Merkle tree or a cloud lock receipt.
            "merkle_root": batch_digest,
            "digest_semantics": "SHA384_CANONICAL_BATCH_DIGEST_NOT_A_MERKLE_TREE",
            "signature_scheme": "HMAC-SHA512-DEMO-PLACEHOLDER",
            "signature_state": "SIMULATED_NOT_PQC",
            "demo_signature": demo_signature,
            "data": data,
        }

        destination = Path(f"worm_batch_{batch_id}.json")
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        try:
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, destination)
        except OSError as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            print(
                f"[WORM-SIMULATION] {timestamp} - local artifact write failed: {exc}"
            )
            return False

        self.batch.clear()
        print(
            f"[WORM-SIMULATION] wrote local artifact {destination.name} "
            f"({len(data)} entries); no S3 Object Lock or PQC signature"
        )
        return True


if __name__ == "__main__":
    logger = PQCWORMLogger(batch_size_threshold=0)
    print("Local WORM simulation logger — no S3 or PQC integration.")
    for index in range(5):
        logger.add_entry(
            {"event": "BOOTSTRAP_LOG", "index": index, "evidence_state": "SIMULATED"}
        )
    logger.commit_batch()
