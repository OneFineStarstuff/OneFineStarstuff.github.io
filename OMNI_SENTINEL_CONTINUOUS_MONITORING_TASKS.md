<title>
Omni-Sentinel Continuous Monitoring and Alerting Register
</title>

<abstract>
This register inventories recurring monitor loops, scheduled checks, UI timers,
and event-triggered governance controls used or proposed for the GIEN and
Omni-Sentinel/Sentinel v2.4 environment. For each item it distinguishes
repository configuration from verified deployment evidence, identifies data
sources and current trust state, and specifies expected behavior and owner-led
remediation after the planned governance, compliance, and observability
updates. All current risk inputs, PCR results and local audit batches described
as simulated are placeholders. This register does not assert that a production
collector, TPM quote verifier, S3 Object Lock service or regulator transmission
service is connected.
</abstract>

<content>

# 1. Operating baseline

**Review date:** 3 December 2026  
**Work package:** WP-137  
**Monitor:** Omni-Sentinel Edition 2  
**Time standard:** UTC timestamps; monotonic process time for intervals.

This document separates four kinds of behavior:

1. Recurring runtime loops with an interval timer.
2. Scheduled jobs defined in workflow configuration or templates.
3. UI-only timers that animate a demonstration.
4. Event-triggered controls that run on import, export, decision or CI events,
   rather than polling.

A timer in source code is not proof that a service is deployed or running.
A runbook that says “daily” is not proof that a scheduler exists. A passing
unit test proves behavior for its test inputs; it does not prove live hardware,
cloud storage, regulatory compliance or operational assurance.

## 1.1 Evidence-state vocabulary

Use the same controlled values in the monitor, API, dashboard and dossier:

- **VERIFIED** — evidence passed the named integrity, provenance, freshness,
  schema and trust checks for the stated scope.
- **REPORTED** — a source supplied the value, but independent verification
  has not completed.
- **SIMULATED** — generated or fixture data. Not a live observation,
  forecast, attestation, WORM commit or compliance result.
- **INFERRED** — derived from cited parent evidence using a versioned formula.
- **STALE** — evidence exceeded its policy freshness limit.
- **UNVERIFIED** — an object exists but a required signature, provenance,
  source identity or integrity check is absent or failed.
- **UNAVAILABLE** — a required input or source was not obtained.
- **CONFLICTED** — authoritative inputs disagree and no approved resolution
  exists.

Missing or stale critical evidence must never be converted to GREEN.
A status badge alone is not a compliance opinion or assurance certificate.

## 1.2 Critical assurance boundary

The Edition 2 monitor currently uses randomised telemetry, a deterministic
simulation attestation result, and local JSON artifacts. The local logger uses
an HMAC-SHA512 demonstration tag. It does not call AWS S3, configure or query
S3 Object Lock, create a PQC signature, or create a Merkle DAG.

The current local batch verifier checks a SHA-384 digest over canonical batch
data. The legacy field name “merkle_root” does not make this digest a Merkle
tree root or inclusion proof.

The following claims are therefore out of scope until the production adapters
exist and have independent verification evidence:

- Live G-SRI from authenticated infrastructure or model-serving sources.
- TPM, vTPM, TEE or RTEE attestation from a signed hardware quote.
- S3 object version, actual Object Lock mode, retain-until date or legal hold.
- ML-DSA, SLH-DSA or other post-quantum signatures from a validated signing
  implementation and governed key custody.
- A Merkle-DAG root, inclusion proof or independent chain-verification result.
- Actual regulator delivery, supervisory receipt, or approval quorum.

The current monitor prints remediation plans and attaches them to local
simulation events. It does not by itself quarantine a workload, execute an
emergency stop, notify a regulator or change a deployment.

# 2. Edition 2 monitor loops

The default monitor configuration is:
- Sample interval: 1 second.
- Checkpoint interval: 60 seconds.
- Local batch persistence interval: 300 seconds.
- Local artifact verification interval: 300 seconds.
- G-SRI elevated band: 70.
- G-SRI intervention band: 85.
- PCR coherence floor setting: 99.6; the current stub does not calculate a
  measured coherence value from PCR evidence.

Intervals are configured in seconds and scheduled with a monotonic clock.
They are independent of sample count. Environment overrides must pass a
finite-positive-value validation before the monitor starts.

## T1 — Systemic-risk telemetry sample and G-SRI

**Purpose:** produce a periodic risk indicator and attach an operational
telemetry snapshot to a local evidence event.

**Current configuration:** every MONITOR_INTERVAL, one second by default.
The code samples synthetic CPU, memory, latency, entropy and fairness-like
values. It uses randomised G-SRI inputs and the thresholds listed above.

**Current sources and state:** local Python random generator and process-local
snapshot; SIMULATED. No live Prometheus, OpenTelemetry, Kafka, Kubernetes,
model-serving or financial institution feed has been verified.

**Expected updated behavior:** authenticated collectors supply observed
metrics. Each value carries unit, observation window, parent evidence IDs,
collector version, formula version, policy version, freshness deadline and
calculation digest. The frontend renders a SIMULATED badge until a real source
and verifier are connected.

**Alert and remediation:** evaluate approved thresholds and dwell rules.
Persist an alert before notification. Freeze only the affected promotion or
protected action. Assign the risk owner, request human review and record the
remediation outcome. Do not execute external actions from the demo monitor.

## T2 — TEE/TPM attestation placeholder

**Purpose:** carry an attestation state beside the risk snapshot so that
policy can require platform-integrity evidence.

**Current configuration:** called on every monitor sample, one second by
default. The current HardwareAttestation method returns true deterministically.
The configured 99.6 floor is not derived from hardware measurements.

**Current sources and state:** local method only; SIMULATED. No signed TPM
quote, PCR set, nonce, certificate chain, vTPM or independent verifier receipt
is connected by this adapter.

**Expected updated behavior:** validate quote signature, node and workload
identity, nonce, timestamp, certificate chain, approved PCR policy hash,
revocation state and freshness. Return a signed verifier result with a stable
evidence ID. Keep the simulation adapter as a separate evidence type.

**Alert and remediation:** absent, stale, unknown, replayed or invalid
attestation becomes UNAVAILABLE, STALE or UNVERIFIED. Hold or quarantine the
affected workload under an approved policy, collect a fresh quote and require
security-owner review before restart.

## T3 — Audit event append

**Purpose:** add each telemetry and alert snapshot to the local audit logger's
pending batch.

**Current configuration:** one add-entry call per monitor iteration. The
monitor sets the logger batch-count threshold to zero so that the separate
300-second timer controls persistence.

**Current sources and state:** the T1 synthetic snapshot, T2 simulation flag,
alert state, reason and remediation-plan strings. Data remains in process
memory until a local batch write succeeds; SIMULATED.

**Expected updated behavior:** append a schema-validated evidence envelope
with stable event ID, source and observation time, classification, digest,
policy version and parent evidence references. Use a bounded durable queue,
idempotency key, backpressure and explicit acknowledgement.

**Alert and remediation:** failed append is an audit pipeline failure. Raise
an alert, stop protected actions that require an audit record, retain the
failed event for controlled retry and prevent an older good record from
masking a failed new write.

## T4 — Local batch persistence

**Purpose:** flush pending events into a file for repeatable test and demo runs.

**Current configuration:** every 300 seconds, using a monotonic scheduler.
The monitor sets batch-count auto-commit to zero. The standalone logger's
default threshold is 10 entries. The current adapter writes a temporary file,
flushes it and atomically renames it locally.

**Current sources and state:** pending in-memory event list; SIMULATED.
The payload's bucket label, COMPLIANCE mode and 10-year retention are simulated
metadata. The HMAC-SHA512 tag is a demonstration integrity tag, not PQC.

**Expected updated behavior:** a separately tested object-store adapter uploads
the signed manifest and payload. A durable commit requires the server-side
object version, bucket identity, actual Object Lock mode, retention-until
timestamp and upload receipt to be read back and verified. Keep the local
adapter for tests, but prevent its evidence type from entering production
policy decisions.

**Alert and remediation:** failed or missing write sets the current batch
state to false. Hold evidence-dependent release, preserve pending events,
retry idempotently and open an owner-assigned incident after the retry budget
is exhausted.

## T5 — Local batch integrity verification

**Purpose:** read the newest local simulation file and check expected metadata
and the canonical batch digest.

**Current configuration:** every 300 seconds. The verifier chooses the newest
candidate by embedded timestamp and batch ID, not filename. It checks the
SIMULATED marker, local storage mode, simulated lock metadata, digest
semantics and SHA-384 digest.

**Current sources and state:** local worm_batch JSON files only; SIMULATED.
No S3 HeadObject, object version, actual retention date, legal hold, bucket
policy, cloud audit receipt, PQC signature or Merkle inclusion proof is read.

**Expected updated behavior:** an independent verifier checks the durable
object version, signed manifest, signature and key ID, Merkle proof, Object
Lock mode, retain-until date, bucket and object version. Keep local integrity
verification labelled as a simulation adapter.

**Alert and remediation:** absence of a required batch, malformed data,
unexpected metadata or digest mismatch is RED for evidence-dependent actions.
Preserve artifacts, stop promotion, open an incident and recover only from a
trusted copy. Never silently fall back to an older valid file when the newest
expected batch is corrupt.

## T6 — Checkpoint heartbeat

**Purpose:** provide a lower-volume operator heartbeat distinct from each
sample.

**Current configuration:** every 60 seconds, using monotonic time.

**Current sources and state:** timestamp, simulated G-SRI, simulated PCR flag
and alert level. Output is process stdout; it is not a durable audit receipt.

**Expected updated behavior:** emit a signed health heartbeat with monitor
version, process identity, sample count, last-successful source timestamps,
last batch ID, last verification ID and active alert. Keep high-frequency
samples in telemetry storage rather than flooding the audit log.

**Alert and remediation:** a missed heartbeat beyond policy timeout creates
a monitor-health alert. Check process health, input freshness, scheduler lag,
queue depth and logger status. Restart only through the controlled supervisor,
with a recorded incident and preserved pending data.

## T7 — Alert evaluation and escalation

**Purpose:** translate risk, attestation and WORM state into a bounded alert
level and proposed remediation plan.

**Current configuration:** evaluated each monitor iteration. The simulation
uses GREEN, EL-1, ELEVATED and RED. Escalation is immediate. De-escalation
requires two clean cycles and an explicit call to the acknowledgement method.

**Current sources and state:** synthetic G-SRI, simulated PCR status and local
artifact-integrity state. Remediation strings are printed and attached to local
events; the acknowledgement method is not wired to a production UI or API.

**Expected updated behavior:** persist and deduplicate alerts before delivery.
Each record must include severity, rule version, metric evidence IDs,
threshold version, dwell time, owner, escalation route, acknowledgement,
exception expiry and resolution evidence.

**Alert and remediation:** missing evidence must not clear an alert.
De-escalate only after recovery evidence and authorised acknowledgement.
A model or monitor must not approve its own exception, raise its own threshold
or authorise its own deployment.

# 3. Other recurring runtime loops

The following code paths are separate from the Python monitor. Their presence
in the repository does not establish that a production service is deployed.

## R1 — RAG performance agent

- **Cadence:** 2,000 ms.
- **Source:** rag-agentic-dashboard/server.js, performance interval.
- **Current state:** SIMULATED in-memory agent and dashboard telemetry.
- **Purpose:** refresh latency and performance panels.
- **After update:** use authenticated service metrics with source time,
  service version, sample size and freshness.
- **Remediation:** stale or missing feed raises an observability alert; show
  the last-good snapshot only with its timestamp.

## R2 — RAG risk agent

- **Cadence:** 8,000 ms.
- **Source:** rag-agentic-dashboard/server.js, risk interval.
- **Current state:** SIMULATED.
- **Purpose:** refresh risk-agent state.
- **After update:** consume signed risk snapshots and versioned thresholds.
- **Remediation:** persist alerts before notification, deduplicate them and
  route to Model Risk.

## R3 — RAG compliance agent

- **Cadence:** 12,000 ms.
- **Source:** rag-agentic-dashboard/server.js, compliance interval.
- **Current state:** SIMULATED.
- **Purpose:** update framework and control summaries.
- **After update:** consume provision-to-control mappings and evidence
  freshness; never infer compliance from a missing assessment.
- **Remediation:** mark a cell UNAVAILABLE or STALE, assign its owner and open
  corrective action.

## R4 — RAG governance agent

- **Cadence:** 15,000 ms.
- **Source:** rag-agentic-dashboard/server.js, governance interval.
- **Current state:** SIMULATED.
- **Purpose:** refresh policy and governance status.
- **After update:** check ownership, approval quorum, exceptions and review due
  dates from signed workflow records.
- **Remediation:** route missing approvals or expired exceptions to the
  governance owner and block protected actions.

## R5 — RAG forecasting agent

- **Cadence:** 20,000 ms.
- **Source:** rag-agentic-dashboard/server.js, forecasting interval.
- **Current state:** SIMULATED fixture series.
- **Purpose:** refresh forecast panels.
- **After update:** use provenance-backed observations and expose horizon,
  assumptions, sample size and uncertainty.
- **Remediation:** mark forecasts unavailable when source quality is low.
  Never render a projection as an observed value.

## R6 — ASI synthesis simulation

- **Cadence:** 10,000 ms.
- **Source:** rag-agentic-dashboard/server.js, synthesis interval.
- **Current state:** SIMULATED and non-authoritative.
- **Purpose:** refresh an experimental synthesis panel.
- **After update:** require independent evaluation and a safety case. Keep it
  unable to change policy, permissions or deployments.
- **Remediation:** pause the simulation and notify the AI Safety owner when
  evidence or evaluation quality is inadequate.

## R7 — RAG state broadcast

- **Cadence:** 3,000 ms.
- **Source:** rag-agentic-dashboard/server.js, state broadcast interval.
- **Current state:** in-process dashboard state.
- **Purpose:** broadcast refreshed UI values.
- **After update:** publish versioned events with source time, evidence state
  and bounded payload size.
- **Remediation:** isolate failed clients, apply backpressure and show stale
  state rather than rebroadcasting old values as current.

**Lifecycle gap:** the inspected RAG scheduler creates several intervals.
Before production, retain timer handles, prevent duplicate initialisation,
isolate exceptions, prevent overlapping cycles and clear timers on shutdown.

## R8 — Browser risk pulse

- **Cadence:** 6,000 ms using a self-rescheduling timeout.
- **Source:** next-app/app/risk/pulse-script.ts; GET /api/risk/scores.
- **Current state:** UI poller; source signature and provenance are not
  established by this script.
- **Purpose:** update the browser risk indicator.
- **After update:** authenticate the endpoint, validate response schema,
  bound request duration, show last-success time, cancel requests on unmount,
  skip polling in hidden tabs and validate message origin and schema.
- **Remediation:** show STALE or UNAVAILABLE on timeout/schema failure.
  Do not substitute zero for missing observations.

## R9 — Token blacklist cleanup

- **Cadence:** 3,600,000 ms (one hour).
- **Source:** backend/utils/tokenBlacklist.js, scheduleTokenCleanup().
- **Current state:** a scheduled cleanup timer exists and logs exceptions.
  The inspected implementation does not show a complete stop/unref/overlap
  contract.
- **Purpose:** remove expired blacklist records.
- **After update:** make setup idempotent, retain the timer handle, prevent
  overlapping runs, clear it on service shutdown and unref where appropriate.
- **Remediation:** measure cleanup lag, count failures and alert Identity
  Platform after repeated failure.

## R10 — Submission transmission UI

- **Cadence:** 900 ms while the modal simulates six progress steps.
- **Source:** gien-supervisory-brief/src/pages/SubmissionPackages.tsx.
- **Current state:** SIMULATED UI progress, not a regulator transmission.
- **Purpose:** illustrate a submission sequence.
- **After update:** retain timer cleanup on close and unmount. Show a real
  server receipt only after authenticated submission integration.
- **Remediation:** cancel the demonstration on close/unmount. Never claim a
  regulator received a package based on animation progress.

## R11 — Submission archive UI

- **Cadence:** 400 ms; local progress increases by 25 percent per cycle.
- **Source:** SubmissionPackages.tsx.
- **Current state:** SIMULATED progress, not a durable archive or WORM upload.
- **Purpose:** illustrate archive generation.
- **After update:** cancel on completion and unmount; link to a real archive
  receipt only after a durable export job succeeds.
- **Remediation:** display a failure state and retain source material for retry.
  Do not fabricate an anchor hash.

## R12 — Governance drift schedule

- **Cadence:** hourly cron string (0 * * * *) appears in templates and
  documentation.
- **Current state:** REPORTED template configuration. An active scheduled
  workflow was not found in the inspected workflow path set.
- **Purpose:** detect repository, policy and infrastructure drift.
- **After update:** deploy an owned, non-destructive scheduled workflow that
  records source commit, policy digest, changed resource IDs, tests and owner.
- **Remediation:** open a finding and block affected releases. The scheduled
  scan must not deploy or perform destructive changes.

# 4. One-shot and event-triggered controls

## O1 — Daily Sentinel operational evidence check

The daily operational-check script is a one-shot CLI, not a permanent daemon.
It requires G-SRI, WORM and attestation JSON and can also check dashboard/API
reachability. Defaults are a 30-minute evidence-age limit and a 900-second
WORM commit-lag limit. The runbook describes a daily procedure, but the
repository evidence inspected here does not prove that a daily scheduler or
production evidence feed is configured.

**After update:** run from an owned scheduler with protected credentials.
Emit timestamped JSON and Markdown results, sign the result manifest and route
each failed control to its owner. Missing, stale, unsigned or inconsistent
evidence blocks evidence-dependent promotion.

## O2 — RAGHealthMonitor

The current frontend page renders fixture metrics and replay data. No active
polling loop was demonstrated in the inspected component. Display SIMULATED
until connected to sealed evaluation events.

## O3 — PromptArchitect

The current page uses local template fixtures and a simulated policy scan.
It is user-initiated, not continuously polling. The target registry requires
immutable template versions, typed variables, diff and review workflow,
evaluation sets, approval state, version-pinned server-side OPA decisions,
canary and rollback.

## O4 — Compliance matrix and heatmaps

The current framework matrix is fixture-driven. It is user-initiated, not a
continuous compliance evaluator. Each framework/control cell must link to
applicability, provision, internal control, evidence ID, scope, assessor,
freshness, result and remediation.

## O5 — OSCAL validation

Validation is event-triggered on import, export and CI. Pin OSCAL 1.1.2 as a
legacy compatibility baseline and add a separate 1.2.3 compatibility lane.
Validate schema, semantic references, profile resolution, identifiers,
evidence URIs and policy completeness. OSCAL is a data format, not a
certification.

## O6 — OPA policy evaluation

Policy evaluation is event-triggered by a decision request or CI/release gate.
Rego bundles must be reviewed, signed and pinned by digest. Store input
evidence IDs, bundle digest, evaluator version, result and explanation. Missing
or malformed evidence is deny/hold for protected actions.

# 5. Common alert lifecycle and remediation

Use one event lifecycle:

NORMAL → PENDING → FIRING → ACKNOWLEDGED → MITIGATING → RESOLVED

Each rule records owner, severity, source, period, timeout, jitter, overlap
policy, freshness limit, threshold version, deduplication key, notification
route, cancellation behavior and runbook. Persist the alert before attempting
external notification.

**Risk or threshold breach:** create the incident, freeze only the affected
promotion/action, preserve source evidence, assign a risk owner and require
human review.

**TEE/TPM failure:** label evidence UNVERIFIED or STALE; hold or quarantine
the affected workload under approved policy; collect a fresh signed quote and
verifier receipt; require security review before restart.

**WORM/storage failure:** set local persistence or verification to false,
preserve pending data, stop evidence-dependent release, retry idempotently,
and verify the uploaded object version and actual Object Lock metadata before
clearing the incident.

**RAG source or pipeline failure:** mark the failing stage and source set,
quarantine only the affected partition where safe, preserve quarantine
evidence, and prevent ungrounded output from supervisory use.

**OSCAL/OPA failure:** reject the affected package or protected action;
return structured errors and remediation guidance; do not silently downgrade
the gate.

**Timer/service failure:** detect stale heartbeat, timer drift, overlapping
runs, queue lag and shutdown faults. Restart only under the service runbook
and record the recovery event.

# 6. Proposed production cadence

These are target service objectives, not proof that the schedules are installed.

| Control | Target cadence | Required source |
|---|---:|---|
| Operational metric sampling | 1–60 seconds by SLO | Authenticated metrics and source timestamps |
| Risk calculation | Each accepted signed snapshot | Versioned metric registry and input evidence |
| TPM/TEE attestation | At workload start and freshness interval | Signed quote, PCR policy and verifier receipt |
| Audit append | Each material model/control decision | Canonical evidence envelope and event ID |
| WORM batch persistence | At most 300 seconds, subject to RPO/SLO | Durable object receipt and version ID |
| WORM verification | After each batch and scheduled recheck | Object metadata, manifest, signature and proof |
| Risk alert evaluation | Each accepted risk snapshot | Policy version and alert rule |
| RAG pipeline health | 2–20 seconds plus failure events | Authenticated stage metrics and evaluation IDs |
| Identity cleanup | Hourly | Token-store records and cleanup lag |
| Drift detection | Hourly target | Repository and infrastructure state |
| Daily dossier | Once per 24-hour period, ending 09:00 UTC | Sealed evidence window and manifest |

# 7. Daily supervisory dossier discipline

The latest completed 24-hour period for this update is:

**2026-12-02 09:00 UTC through 2026-12-03 09:00 UTC.**

Any later window remains OPEN until its end timestamp. The dossier dated
2026-12-04 must remain a DRAFT FUTURE-WINDOW TEMPLATE until 2026-12-04
09:00 UTC. It must not be labelled sealed, certified, accepted, transmitted
or complete before evidence is received and verified.

Each daily dossier records start/end timestamps, source coverage, all GIEN
indices with units/formula/threshold versions, control domains 01–10,
StaR-MoE evidence where available, RAG metrics and fairness, latency and
drift evidence only where source-backed, TEE/TPM quote references, WORM
object version and actual retention receipt where connected, OSCAL schema
version and validation result, OPA bundle digest, CI workflow names/run IDs/
exact commit SHA, unresolved incidents, exceptions and an explicit evidence
state breakdown.

If source evidence is unavailable, state UNAVAILABLE. Do not fill gaps with
synthetic values or invented Merkle roots, PQC signatures, object versions or
regulator receipts.

# 8. Prioritised implementation

**P0 — Immediate**
1. Keep the Edition 2 monitor and local logger explicitly SIMULATED.
2. Keep tests for seconds-based scheduling, missing/corrupt local batches,
   failed commit preservation and alert recovery.
3. Correct every task cadence and source path in the register.
4. Mark dossier338 as an unsealed future template until its window closes.
5. Replace the oversized, diverged PR diff with a scoped, reviewable change.

**P1 — Evidence foundation**
1. Define the canonical evidence envelope and metric registry.
2. Add source authentication, timestamps, freshness and schema validation.
3. Replace the PCR stub with signed quote verification.
4. Implement S3 Object Lock upload and read-back verification.
5. Separate canonical batch digests from Merkle proofs and actual PQC
   signatures.

**P2 — Governance and observability**
1. Connect RAG agents to authenticated metrics and lifecycle-managed timers.
2. Deliver PromptArchitect versioning, evaluation, approval and rollback.
3. Connect compliance matrices to versioned provision/control/evidence maps.
4. Implement OSCAL import/export validation and server-side OPA decisions.
5. Add explainability lineage, alert history and reproducible regulator export.

**P3 — Assurance expansion**
1. Add ZK proofs only for specified, reviewable disclosure predicates.
2. Treat EAIP as a proposed internal interoperability profile with versioned
   schemas and conformance tests, not as an adopted global standard.
3. Require independent frontier-model evaluations, containment safety cases,
   red-team review, emergency-stop exercises and restart gates.

</content>

## Source paths inspected

- omni_sentinel_24h_monitor.py
- pqc_worm_logger.py
- tests/test_omni_sentinel_monitor_edition2.py
- rag-agentic-dashboard/server.js
- next-app/app/risk/pulse-script.ts
- backend/utils/tokenBlacklist.js
- gien-supervisory-brief/src/pages/SubmissionPackages.tsx
- scripts/daily_sentinel_operational_check.py
- docs/reports/DAILY_SENTINEL_V24_DEVSECOPS_RUNBOOK.md
