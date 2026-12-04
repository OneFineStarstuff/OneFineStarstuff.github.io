# Omni-Sentinel Continuous Monitoring and Alerting Task Register

<title>
Omni-Sentinel Continuous Monitoring and Alerting Task Register — Loop Inventory, Configuration Baseline, and Post-Update Behavior (WP-137, 2026-12-03)
</title>

<abstract>
This register clarifies, documents, and summarizes every continuously looping monitoring and alerting task required for the Omni-Sentinel environment as of work package WP-137. For each task it records the purpose, the current configuration, the polling or scheduling frequency, the telemetry sources consumed (including G-SRI systemic-risk telemetry, TEE/TPM PCR_MATCH attestation, and pqc_worm_logger S3 Object Lock verification of sealed WORM evidence), and the expected behavior and remediation actions after the planned governance, compliance, and observability updates are applied. The register covers six in-process loop tasks implemented in omni_sentinel_24h_monitor.py Edition 2 (G-SRI computation, TEE/TPM PCR attestation, WORM evidence append, WORM batch commit, S3 Object Lock batch verification, checkpoint logging) and ten supervisory-plane loop tasks owned by the GIEN/Sentinel control planes (CI trust gates, zkML proof-pipeline health, OSCAL diff monitoring, Supervisory Digital Twin Panels 13-15 replay, Kubernetes/GitOps posture, constitutional invariant verification, quorum and kill-switch heartbeats, treaty-grade cryptographic governance, early-warning aggregation, and daily dossier sealing). The alerting ladder (GREEN / EL-1 / ELEVATED / RED) and the remediation action map are specified per task, including fail-closed semantics. All values reported here describe a fictional governance simulation; operational metrics are simulated placeholders and carry no real-world regulatory force.
</abstract>

<content>

**Edition:** Edition 2 — WP-137 (2026-12-03)
**Classification:** CONFIDENTIAL — BOARD USE ONLY (fictional governance simulation)
**Scope:** Omni-Sentinel / Sentinel v2.4 / GIEN planetary governance mesh
**Normative references:** CFE-1.0; Protocol SGR-028; GIEN dossier series 2026-337 and 2026-338; NIST FIPS 203/204/205; OSCAL 1.1.2; EU AI Act (Regulation (EU) 2024/1689); DORA (Regulation (EU) 2022/2554)

---

## 1. Purpose and reading guide

This register is the single authoritative inventory of the continuously looping monitoring and alerting tasks for the Omni-Sentinel environment. It exists so that (a) a duty governance engineer can enumerate what loops exist, why, and at what cadence; (b) a regulator-facing auditor can trace each alert to a telemetry source and a remediation action; and (c) the planned governance, compliance, and observability updates have an explicit before/after behavioral contract for every task.

Two planes of looping are documented:

1. **The in-process plane** — six tasks (T1-T6) that run inside `omni_sentinel_24h_monitor.py` Edition 2 as one loop. These are the tasks most directly affected by this work package.
2. **The supervisory plane** — ten tasks (S1-S10) owned by the GIEN/Sentinel control planes and CI system. These are documented at configuration-baseline level with their dossier-observable outputs.

Each task entry follows a fixed schema: Purpose | Current configuration | Polling / scheduling frequency | Telemetry sources | Expected behavior after governance, compliance, and observability updates | Alerting and remediation.

---

## 2. The alerting ladder (common to all tasks)

The GIEN early-warning ladder is used by every looping task. Levels are evaluated per cycle and escalate immediately; de-escalation requires two consecutive clean cycles plus duty-engineer acknowledgment.

| Level | Meaning | Loop semantics | Principal remediation actions |
|---|---|---|---|
| GREEN | All indicators within thresholds | Continue at BASELINE compute-governance posture | None; continue monitoring |
| EL-1 | Early-warning band entered | Continue loop; log excursion to WORM ledger | Notify duty governance engineer; double sampling rate for the affected indicator; annotate next dossier window |
| ELEVATED | Elevated band or control degradation | Promotion gates freeze (fail-closed CI) | Open supervisory incident ticket; page on-call quorum; run Digital Twin Panels 13-15 replay; prepare intervention policy selection |
| RED | Intervention threshold, attestation failure, or WORM seal failure | Monitor halts (exit code 2); deployments blocked | Fail-closed halt; VoiceCommander emergency-stop broadcast; full crisis quorum page (5/5 heartbeats); seal incident window root; transmit proof to treaty secretariats |

Remediation actions are emitted to the WORM ledger at alert time so the action record is sealed in the same evidence chain as the triggering telemetry.

---

## 3. In-process loop tasks (omni_sentinel_24h_monitor.py Edition 2)

Edition 2 (this work package) replaces Edition 1 with: a structured alerting engine, a new S3 Object Lock verification task (T5), remediation hooks, and environment-variable interval control so the sandbox acceleration and the production cadence share one code path. The loop task inventory below is mirrored in the module docstring.

### T1 — G-SRI systemic-risk computation

- **Purpose.** Compute the Global Systemic Risk Index each cycle so the environment's aggregate systemic-risk posture is continuously observable and alertable, rather than only at daily dossier seal time.
- **Current configuration.** `GSRIEngine.calculate(TelemetrySnapshot)`. Weighted sum over four simulated channels — interconnectedness 0.3, substitutability 0.2, complexity 0.4, concentration 0.1 — plus a +10.0 latency penalty above 500 ms. Intervention threshold 85.0; elevated band 70.0. Weights trace to the sealed dossier series.
- **Polling / scheduling frequency.** Every `MONITOR_INTERVAL` seconds: 1 s in the sandbox, 60 s in production. Thresholds are env-overridable (`G_SRI_THRESHOLD`, `G_SRI_ELEVATED`).
- **Telemetry sources.** `TelemetrySnapshot` from `omni_sentinel_cli` — alignment resonance, Shannon routing entropy, ingress token entropy density, demographic parity gap, CPU percent, memory available, latency ms and latency blocks, region, phase.
- **Expected behavior after updates.** The governance update replaces the literal channel weights with OSCAL-referenced weights (rev-linked to the dossier series), so any G-SRI value is traceable to a sealed control revision; the compliance update binds threshold changes to a Rego policy decision (threshold changes require a quorum-signed policy commit); the observability update exports every per-cycle G-SRI series point to the telemetry store, making the daily dossier value a reduction over exported points rather than an independent draw.
- **Alerting and remediation.** GREEN below ~59.5; EL-1 in the early-warning band; ELEVATED at >= 70.0; RED at >= 85.0 (see Section 2 ladder). Escalations print and ledger-seal the remediation action list.

### T2 — TEE/TPM PCR attestation check

- **Purpose.** Continuously assert that the hardware root of trust matches the expected measured boot state (PCR_MATCH), so compute governance remains anchored to attested hardware.
- **Current configuration.** `HardwareAttestation.verify()` returns deterministic `PCR_MATCH=TRUE`. The PCR coherence floor constant is exposed (default 99.6%, env-overridable via `PCR_COHERENCE_FLOOR`) in preparation for the fleet-wide switchover.
- **Polling / scheduling frequency.** Every `MONITOR_INTERVAL` seconds (same cadence as T1).
- **Telemetry sources.** Simulated TPM PCR quote replay; in the dossier series this corresponds to the 52-node RTEE attestation density (dossier-337: 52/52 nodes at 99.7% coherence).
- **Expected behavior after updates.** The governance update replaces the constant with a replay of the last 52 RTEE node quotes with a >= 99.6% coherence floor; below the floor the alert level escalates to ELEVATED and the fail-closed gate blocks promotion. The observability update feeds each node's quote age into the same store, so stale quotes (age > 15 min) degrade coherence before they can silently fail.
- **Alerting and remediation.** PCR_MATCH=FALSE is a RED condition (fail-closed halt): emergency-stop broadcast, full crisis quorum page, incident window seal. Coherence between 99.0% and 99.6% post-update is ELEVATED: CI promotion freeze plus twin-panel replay.

### T3 — WORM evidence append

- **Purpose.** Append every cycle's status record (G-SRI, alert level, attestation, telemetry) to the WORM evidence batch so that the audit trail is built continuously, not reconstructed later.
- **Current configuration.** `PQCWORMLogger.add_entry(status)`; batch flush threshold 10 entries. Entries are SHA-384-hashed at commit time.
- **Polling / scheduling frequency.** Every `MONITOR_INTERVAL` seconds (appended to the in-memory batch; physical persistence happens at T4).
- **Telemetry sources.** The composite status dict from T1/T2/T5: timestamp, g_sri, g_sri_status, alert_level, alert_reason, attestation, worm_lock_verified, telemetry.
- **Expected behavior after updates.** The compliance update adds an entry-level ML-DSA-87 signature stub so entries are individually attributable before batching; the observability update records the entry-to-batch mapping for gap-free replay (the ledger gap-free property reported in each dossier becomes machine-checked).
- **Alerting and remediation.** Append failures surface as batch-commit failures at T4 (RED: evidence seal integrity cannot be guaranteed).

### T4 — WORM batch commit

- **Purpose.** Seal and persist WORM evidence batches with Object Lock metadata, producing the `worm_batch_<id>.json` artifacts that stand in for S3 objects in the sandbox.
- **Current configuration.** `PQCWORMLogger.commit_batch()`: SHA-384 Merkle-style batch root; hybrid PQC signature placeholder (HMAC-SHA-512 keyed by `OMNI_SENTINEL_HMAC_KEY`, labeled ML-DSA-65 + SPHINCS+); object lock mode COMPLIANCE; retention 10y; simulated bucket `kacg-gsifi-worm-evidence-prod`.
- **Polling / scheduling frequency.** Every `BATCH_INTERVAL` seconds (sandbox 300 s at 1 s cadence; production every 300 cycles = 5 h at 60 s cadence, aligning to the dossier's 26-artifact-per-window expectation).
- **Telemetry sources.** The accumulated T3 batch.
- **Expected behavior after updates.** The compliance upgrade replaces the HMAC placeholder with real FIPS 204 ML-DSA-87 primary, Falcon-1024 high-throughput, and FIPS 205 SLH-DSA backstop signatures, matching the three-signature block in every dossier; the governance update makes the bucket upload real (boto3 PutObject with ObjectLockEnabled) so T5 verifies live S3 state.
- **Alerting and remediation.** Commit failure is RED: the window cannot be sealed; incident ticket plus crisis quorum page; retry with backoff; if unsealable, the window is recorded as ledger-gap-positive and the dossier readiness certificate is withheld.

### T5 — pqc_worm_logger S3 Object Lock batch verification (new in Edition 2)

- **Purpose.** Independently re-verify the most recently sealed WORM batch — Object Lock mode, retention period, and Merkle root — so that evidence tampering or misconfiguration is detected within one verification interval, not at dossier seal time.
- **Current configuration.** `WORMObjectLockVerifier.verify_latest()` reads the newest `worm_batch_*.json` artifact and asserts: `object_lock_mode == "COMPLIANCE"`, `retention_period == "10y"`, and recomputed SHA-384 root over the `data` array equals the stored `merkle_root`. A missing artifact set is not a failure (nothing committed yet); an unreadable artifact, a lock-mode mismatch, a retention mismatch, or a root mismatch each fail the verification.
- **Polling / scheduling frequency.** Every `VERIFY_INTERVAL` seconds (default 300 s; production 5 h), offset from T4 so it always inspects a completed batch.
- **Telemetry sources.** The committed WORM batch artifacts themselves — the S3 Object Lock metadata fields and the batch Merkle root.
- **Expected behavior after updates.** The observability update moves verification from local files to a live S3 `HeadObject` call asserting `ObjectLockLegalHoldStatus` and `RetentionUntilDate` on bucket `kacg-gsifi-worm-evidence-prod`; the compliance update extends the check to all sealed artifacts of the current dossier window (26 expected) rather than only the newest; the governance update chains each verified root to the window root so the daily dossier's chain-linkage assertion (dossier-N root chained to dossier-N-1) is machine-checked.
- **Alerting and remediation.** Any verification failure is RED: fail-closed halt; emergency-stop broadcast; incident window seal and treaty-secretariat proof transmission; the affected artifact is quarantined (read-only copy retained under legal hold) while the ledger is re-verified from the last known-good window root.

### T6 — Checkpoint log

- **Purpose.** Emit a human-readable checkpoint line on a fixed cadence (G-SRI, PCR status, alert level) so long-running loops are observable in logs and the 24h window is reviewable.
- **Current configuration.** Print at every `CHECKPOINT_INTERVAL` seconds (sandbox 60 s; production 60 cycles = 1 h, giving 24 checkpoints per 24h window).
- **Polling / scheduling frequency.** Every `CHECKPOINT_INTERVAL` seconds.
- **Telemetry sources.** Current cycle status from T1/T2 and the alert engine.
- **Expected behavior after updates.** The observability update converts checkpoints to structured JSON logs shipped to the telemetry store with a 30-day hot retention; the compliance update binds the checkpoint stream to the DORA ICT-related incident log fields so incident timelines assemble automatically.
- **Alerting and remediation.** None of its own; a checkpoint silence of > 2x interval raises EL-1 (possible loop hang) via the watchdog.

---

## 4. Supervisory-plane loop tasks

These tasks run in the GIEN/Sentinel control planes and CI system. Each is listed with its current configuration baseline (as sealed in dossier-337) and its post-update contract. Frequencies marked (24h) complete once per evaluation window; the remainder are continuous.

### S1 — CI trust gates (fail-closed promotion)

- **Purpose.** Block any promotion to main that lacks a green dossier lineage, passing PQC signatures, and quorum approval; the trust backbone of the repository.
- **Current configuration.** 219/219 zero-trust posture checks green on main; gates green (dossier-337).
- **Frequency.** Per commit / per PR (event-driven, effectively continuous).
- **Telemetry sources.** Repository commit SHAs, dossier Merkle roots, PQC signature blocks, OPA-Rego policy decisions.
- **Post-update behavior and remediation.** After the compliance update, gates additionally require an EU AI Act Article 17 quality-management evidence object and a DORA Article 30 ICT third-party register entry per release; missing evidence fails the gate closed. Remediation: promotion freeze; evidence completion; re-run. After the observability update, gate decisions export to the telemetry store with a 10-year WORM copy (SEC 17a-4 style retention).

### S2 — zkML proof-pipeline health

- **Purpose.** Continuously assess the zk-SNARK/STARK proof pipeline (health, p99 proving latency, SnarkPack batching, fairness).
- **Current configuration.** Health 99.5%; p99 latency 3.4 s; Disparate Impact Ratio 0.929 against the 0.800 fair-lending floor (dossier-337).
- **Frequency.** Continuous with per-window seal; 55th consecutive fair floor pass at window 337.
- **Telemetry sources.** Prover/verifier stage timings, proof acceptance counters, fairness audit outputs.
- **Post-update behavior and remediation.** The governance update adds zk-STARK Stage C completion checks (build day tracking, currently day 36→37); the compliance update binds the DI ratio floor to Rego policy with automatic ELEVATED on 2 consecutive sub-floor readings. Remediation: retrain or rollback of the affected model shard; proof pipeline quarantine.

### S3 — OSCAL diff monitoring (Δ_OSCAL)

- **Purpose.** Detect and classify changes in the OSCAL control corpus across the 17-regime crosswalk so silent control drift is impossible.
- **Current configuration.** Rev 1165; Δ_OSCAL 0 for window 337.
- **Frequency.** Continuous (diff on every corpus commit); per-window freeze at seal.
- **Telemetry sources.** OSCAL 1.1.2 SSP/assessment-results revisions, 17-regime crosswalk state.
- **Post-update behavior and remediation.** The compliance update routes every non-zero Δ_OSCAL to an EL-1 minimum alert with mandatory regulator notification if the diff touches EU AI Act high-risk obligations or DORA ICT risk management controls. Remediation: control re-mapping; quorum sign-off; dossier annotation.

### S4 — Supervisory Digital Twin Panels 13-15 replay

- **Purpose.** Continuously replay authoritative decisions in the twin panels and compare bit-identical outputs, detecting behavioral drift in Autonomous Supervisory Agents.
- **Current configuration.** 1,510 checks, 100% bit-identical, ninth window under the confirmed 3 m 08 s / 3 m 07 s reference mark; ASA drift +0.01σ contained (dossier-337).
- **Frequency.** Continuous shadow replay; full pass per window.
- **Telemetry sources.** ASA decision traces, panel replay transcripts, reference mark timings.
- **Post-update behavior and remediation.** The governance update adds kill-switch heartbeat telemetry (5/5, median 1.6 s) to the same replay pass; any non-identical replay is ELEVATED with ASA containment; two consecutive failures is RED with emergency-stop.

### S5 — Kubernetes/GitOps zero-trust posture

- **Purpose.** Continuously verify cluster and deployment posture (219 checks) against the zero-trust baseline.
- **Current configuration.** 219/219 checks; gVisor overhead 3.6%; vkFMv3 steady with no rotation debt (dossier-337).
- **Frequency.** Continuous reconciliation (GitOps controller).
- **Telemetry sources.** Cluster admission audits, image provenance (SLSA), gVisor runtime metrics.
- **Post-update behavior and remediation.** The planned vkFMv3→vkFMv4 rotation (CLASS_1 draft merged as WP-136) makes key rotation a monitored loop task with rotation-debt alerts. Remediation: posture drift → ELEVATED, promotion freeze until reconciled.

### S6 — Constitutional invariant verification (TLA+)

- **Purpose.** Continuously model-check the treaty-grade constitutional invariants under CFE-1.0 / Protocol SGR-028.
- **Current configuration.** TLA+ rev 1198; 72/72 invariants passing; epochs 2026-2035 and 2035-2100+ covered (dossier-337).
- **Frequency.** Per invariant-suite revision (continuous on spec change); per-window seal.
- **Telemetry sources.** TLA+ model-check outputs, SGR filing records.
- **Post-update behavior and remediation.** Any invariant failure is RED: fail-closed everything; emergency college session. Post-update, the suite is scheduled to absorb the SGR-031 closure backlog and the vkFMv4 rotation invariants.

### S7 — Quorum and kill-switch heartbeats

- **Purpose.** Verify that the human crisis quorum is reachable and the kill-switch path is live.
- **Current configuration.** 5/5 heartbeats, median 1.6 s (dossier-337).
- **Frequency.** Continuous heartbeat (sub-minute cadence in simulation).
- **Telemetry sources.** Quorum member acknowledgement latencies, VoiceCommander channel status.
- **Post-update behavior and remediation.** A missed heartbeat degrades to ELEVATED; 3/5 quorum unreachability for 15 minutes is RED with treaty secretariat notification.

### S8 — Treaty-grade cryptographic governance (PQC ledger)

- **Purpose.** Maintain the ML-DSA-87 / Falcon-1024 / SLH-DSA signature regime and the chain-linked window roots (dossier-337 root chained to dossier-336).
- **Frequency.** Per window seal; key material monitored continuously.
- **Telemetry sources.** Window Merkle roots, signature verification results, key rotation records.
- **Post-update behavior and remediation.** The WP-136 rotation draft (vkFMv3→vkFMv4, CLASS_1, inert) introduces rotation-debt monitoring: any rotation past its scheduled window without completion escalates EL-1→ELEVATED. Remediation: emergency rotation procedure; quorum re-signing.

### S9 — Early-warning aggregation

- **Purpose.** Aggregate all task alert levels into the single window alert state reported in the dossier (dossier-337: GREEN, EL-1; compute governance BASELINE for the ninth consecutive drill-free window).
- **Frequency.** Continuous aggregation; window freeze at seal.
- **Telemetry sources.** All tasks T1-T6 and S1-S8 alert outputs.
- **Post-update behavior and remediation.** The observability update makes the aggregation rule itself Rego-encoded, so the window alert state is reproducible from exported telemetry. Remediation: inherits the highest constituent alert level.

### S10 — Daily dossier sealing and transmission

- **Purpose.** Freeze the 24h evaluation window (09:00 UTC to 09:00 UTC), seal the ten-section dossier, sign with the three PQC primitives, chain the Merkle root, and transmit the proof package.
- **Current configuration.** Dossier-337 sealed and transmitted (Google Drive docx+PDF, Notion, GitHub, knowledge baseline). Next: dossier-338, Friday 2026-12-04, window 2026-12-03 09:00 → 2026-12-04 09:00 UTC.
- **Frequency.** Daily at window close (09:00 UTC).
- **Telemetry sources.** All of the above; window roots of T4/T5; OSCAL rev; TLA+ rev.
- **Post-update behavior and remediation.** After the compliance update the certificate block additionally asserts EU AI Act Article 17 QM evidence completeness and DORA Article 30 register state. Remediation for unsealable windows: certificate withheld; regulator notified; incident timeline assembled from S1/S5 logs.

---

## 5. Cross-task remediation summary

| Trigger | Level | Immediate actions | Owner |
|---|---|---|---|
| G-SRI >= 85.0 | RED | Fail-closed halt; emergency-stop; quorum page; window seal | Duty governance engineer |
| G-SRI >= 70.0 | ELEVATED | CI promotion freeze; twin replay; incident ticket | On-call quorum |
| G-SRI early-warning band | EL-1 | Duty page; 2x sampling; dossier annotation | Duty engineer |
| PCR_MATCH=FALSE | RED | Fail-closed halt; emergency-stop; window seal | Hardware attestation owner |
| PCR coherence < 99.6% (post-update) | ELEVATED | Promotion freeze; node quarantine | RTEE fleet owner |
| WORM commit failure | RED | Window unsealable; incident ticket; retry with backoff | Evidence custodian |
| S3 Object Lock verification failure | RED | Fail-closed halt; artifact quarantine; re-verify from last good root | Evidence custodian |
| zkML DI ratio < 0.800 twice | ELEVATED | Model shard rollback; pipeline quarantine | Model risk owner |
| Δ_OSCAL non-zero | EL-1 (min) | Control re-mapping; quorum sign-off | Compliance owner |
| Non-identical twin replay | ELEVATED→RED | ASA containment; kill-switch if repeated | Supervisory plane owner |
| Quorum 3/5 unreachable 15 min | RED | Treaty secretariat notification | Secretariat |

---

## 6. Post-update expected end state

Once the governance, compliance, and observability updates land:

1. **Every loop task's thresholds and weights are policy-encoded** (OSCAL-referenced, Rego-enforced), so alert behavior is reproducible from the sealed control corpus rather than code literals.
2. **Every alert and remediation is evidence-sealed** in the WORM ledger at emission time, closing the loop between detection, decision, and proof.
3. **S3 Object Lock verification is live** (HeadObject against `kacg-gsifi-worm-evidence-prod`) and covers all 26 window artifacts, with window-root chain-linkage machine-checked at dossier seal.
4. **The alert ladder is the single aggregation surface** for the daily dossier early-warning line, and the watchdog rule (checkpoint silence > 2x interval → EL-1) covers loop-hang failure mode.
5. **Fail-closed is the default on evidence, attestation, and integrity failures** — the environment degrades to safety, not to silence.

---

## 7. Validation record (WP-137)

- In-process plane unit checks: alert ladder transitions GREEN→RED→ELEVATED→RED(PCR)→RED(WORM) verified; G-SRI computation bounded 0-100; WORM Object Lock verification verified against a committed batch (lock=COMPLIANCE, retention=10y, SHA-384 root match).
- Live loop run (accelerated intervals, 5 s): checkpoints emitted with alert level; batches committed; T5 verified the newest batch; clean shutdown path exercised.
- Supervisory plane baselines cross-checked against dossier-337 sealed values.

*This is a fictional governance simulation with simulated data. Omni-Sentinel, GIEN, and all telemetry values are invented for continuity of a simulation exercise and carry no real-world regulatory force.*

</content>
