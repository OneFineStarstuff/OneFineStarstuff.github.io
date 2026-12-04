# Omni-Sentinel Continuous Monitoring and Alerting Task Register

| Field | Value |
| --- | --- |
| Document ID | OMNI-REG-MON-001 |
| Work package | WP-137 |
| Edition | 1.0, 2026-12-04 |
| Status | NORMATIVE REGISTER, CLASS_1, PUBLIC-SIM |
| Owner | GIEN Supervisory Automation Cell (fictional) |
| Review cadence | updated by the work package that changes a loop |

> Fictional simulation notice. GIEN, Omni-Sentinel, Sentinel v2.4 and
> every index, threshold, identifier and drill in this register are
> fictional simulated data with placeholder values. Nothing here
> measures a real deployment.

## 1. Purpose and scope

This register is the single authoritative catalog of every continuously
looping monitoring and alerting task required to operate the
Omni-Sentinel environment and to keep the GIEN supervisory dossier
pipeline trustworthy. For each task it records the purpose, the current
configuration, the polling or scheduling frequency, the telemetry
sources, the expected behavior after the planned governance,
compliance and observability updates are applied, and the remediation
ladder.

Three loop classes are in scope:

- Class A, platform and repository loops: repository-resident automation
  whose workflow or code configuration can be inspected. External
  scheduler, deployment, and knowledge-service claims are marked
  REGISTER-REPORTED / NOT INDEPENDENTLY VERIFIED unless separately
  evidenced.
- Class B, simulated supervision loops: fictional Omni-Sentinel telemetry
  and control loops reported by the daily simulation dossiers. Their
  values are placeholders, not observations of a real deployment.
- Class C, delivery assurance loops: the cross-channel dossier safety net
  and duplicate-delivery guard. Its external scheduler configuration is
  recorded but not independently verified from repository code.

Out of scope: one-shot incident response playbooks (containment
architecture report) and quarterly compendium production (egrc/).

## 2. How to read an entry

Every entry lists the same fields: purpose, current configuration,
frequency, telemetry sources, expected behavior after the planned
updates, and remediation.

Class B loops map findings to a four-level ladder:

- L0 BASELINE: within tolerance, record only.
- L1 WARN: note in the dossier, no action.
- L2 ELEVATED: compute governance escalation, hold affected college
  votes.
- L3 CRITICAL: fail closed, freeze the affected release gate, page
  supervisory on-call, require a signed re-seal.

Class A and Class C loops use a binary pass/repair model instead of
the ladder.

## 3. Class A, platform and repository loops

### A-01 Daily supervisory dossier dispatcher

- Purpose: produce the daily GIEN regulator dossier for the 24 h
  evaluation window ending 09:00 UTC.
- Register-reported configuration (not verified through the external
  scheduler in this review): scheduled task "Daily GIEN Supervisory
  Dossier", ID ee980045, cron `30 15 * * *` in Asia/Rangoon (09:00 UTC).
  The recorded prompt embeds prior baselines and delivery guards. Treat
  the cadence as an intended schedule until a scheduler execution record
  confirms it.
- Frequency: daily at 09:00 UTC; a run may start up to 60 min late.
- Telemetry sources: repository git state, prior dossier baseline
  block, work package ledger.
- Expected behavior after planned updates: cadence unchanged. Once
  the e2e EGRC CI wiring lands (gated on neutral PR #286), the
  dispatcher PR must also pass the EGRC end-to-end gate before merge.
- Evidence status: the recurring task ID and cron are recorded by this
  register; the scheduler itself is external to this repository and was
  not independently queried in this review.
- Remediation: if the dossier is missing by 11:00 UTC, Class C-01
  verifies and repairs only the missing delivery legs.

### A-03 CI trust gates and PR quality loop

- Purpose: keep every PR lint-clean and trust-gated before merge.
- Current configuration: GitHub Actions workflows run on push / pull
  request, with path-scoped `gien-platform-ci.yml`. At inspected HEAD
  b5ba126, `gien-trust-gates.yml` fails before jobs start because the
  `REPRODUCIBLE:` step-name colon is unquoted. PR #286 contains the
  quoting correction but its trust-gates check still reported
  `startup_failure`; do not assume the PR alone resolves the workflow.
  The same HEAD's Super-Linter run reports three textlint findings
  (ID, repository, PDF); Deno failed during setup with `TypeError:
  terminated`, before lint/tests ran.
- Frequency: per push and per PR.
- Telemetry sources: workflow run results, check runs on the head
  commit.
- Expected behavior after planned updates: after #286 merges, the
  trust gate parses and the EGRC e2e wiring work package can land.
  Post-update behavior is a hard fail-closed gate on any red check.
- Remediation: a red check blocks merge. Lint-only repair PRs stay
  neutral and are never auto-merged.

### A-04 Pre-commit and policy-engine bootstrap loop

- Purpose: catch lint, formatting and policy drift before push.
- Current configuration: .pre-commit-config.yaml hooks on staged
  files, with local editor integrations under .idx/. The OPA policy
  engine is bootstrapped by download at hook time and is not yet
  pinned.
- Frequency: per commit attempt and per CI run.
- Telemetry sources: hook exit codes, bootstrap checksum logs.
- Expected behavior after planned updates: the OPA pin-fill quorum
  ticket (lever L-Q2027-Q1-01) replaces the bootstrap download with
  a pinned, checksum-verified engine, so policy evaluation becomes
  deterministic in CI and locally.
- Remediation: a failing hook blocks the commit; fixes ship as their
  own neutral PR.

### A-05 Deployment health loop (Vercel and Netlify)

- Purpose: confirm the published governance webapp deploys on every
  change.
- Register-reported configuration: deploy previews on PRs and production
  deployment after merge to main. This review did not validate Vercel or
  Netlify provider-side deployments, project bindings, or deployment
  credentials; current external health is UNKNOWN.
- Frequency: intended per PR and per merge to main; provider-side run
  evidence is required to confirm.
- Telemetry sources: deploy status, build logs.
- Expected behavior after planned updates: the export-path watermark
  coverage work package adds a check so a deploy whose export paths
  lack watermark coverage fails the preview.
- Remediation: the deploy-netlify failure class is owned by neutral
  PR #166; failures are diagnosed there, never worked around
  silently.

### A-06 Branch hygiene loop

- Purpose: keep the delivery branch identical to main at the start
  of each work package so racing duplicates cannot diverge.
- Current configuration: the delivery branch genspark_ai_developer is
  recreated fresh from main before each delivery PR. Session note
  2026-12-04: no branch-delete tool was exposed, so a fresh branch
  name (wp-137-monitoring-register-2026-12-04) carried this work
  package instead.
- Frequency: per work package.
- Telemetry sources: open PR list filtered by head branch.
- Expected behavior after planned updates: unchanged.
- Remediation: an unexpected open PR from a delivery branch is
  flagged, never merged blindly. Racing note 2026-12-04: PR #308
  (fabricates a dossier for the unobserved 2026-12-04 window and
  carries a 96-hex-character root) and PR #309 (duplicate register)
  must stay unmerged.

### A-07 Knowledge baseline loop

- Purpose: keep the durable Knowledge ledger in sync with every
  delivery.
- Register-reported configuration: unique-anchor updates to the Projects
  Knowledge topic after each merged PR. The connected Knowledge service
  is outside repository evidence and was not independently inspected.
- Frequency: intended per delivery / turn; verify with service receipt.
- Telemetry sources: Knowledge bullets, work package ledger.
- Expected behavior after planned updates: unchanged.
- Remediation: a missing bullet is a repair leg, added by the next
  verification turn.

## 4. Class C, delivery assurance loop

### C-01 Dossier safety-net chain

- Purpose: guarantee each daily dossier is verified on all four
  channels even when a dispatcher leg fails.
- Register-reported configuration (external scheduler not independently
  verified here): one-time tasks named "Dossier-NNN safety net
  (one-time)" intended for 11:00 UTC daily; the register records an
  active-slot limit of 5 and a terminal-state constraint for completed
  tasks. Retain scheduler run IDs and API responses as evidence before
  treating these settings as current.
- Frequency: daily at 11:00 UTC, one chain link per day.
- Telemetry sources: GitHub main, Notion workspace search, Google
  Drive folder listing, Knowledge baseline.
- Expected behavior after planned updates: unchanged. This register
  becomes the reference the net prompts embed instead of ad-hoc
  prose.
- Remediation: known failure mode, fire-sessions usually lack the
  scheduling tools, so the next verification turn must create or
  repurpose the next net directly. Never touch paused dispatcher
  4c6448ae or paused legacy nets 9bb5bf3c and ff283ca7. Permanent
  0-byte Drive artefacts 1oOrdvKRJKjeLAC-hHiRCIy_VaSr61iav and
  18JxtmIjOuH-kyYdOqY2s39HubP-_-tjF are flagged for manual deletion
  and always ignored by the guard.


## 5. Class B, simulated supervision loops

All values in this class are fictional placeholders taken from
dossier-337 (window 2026-12-02 09:00 to 2026-12-03 09:00 UTC). The
loops and thresholds are the simulation contract; the numbers are not
measurements of any real system. Except where a repository demo loop is
identified explicitly, the listed polling cadences are intended or
simulated cadences, not evidence of deployed collectors.

### B-01 Systemic-risk index poller

- Purpose: maintain the GIEN systemic-risk index family that anchors
  every dossier: S_sys, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII,
  A-SRI, P-SRI, p(doom), p(doom)_kernel, delta_drift, delta_OSCAL.
- Simulation baseline only: dossier-337 reports a 24 h roll-up ending
  09:00 UTC, including G-SRI 24.3, S_sys 0.160 and p(doom) 0.05%.
  Repository reality: `omni_sentinel_24h_monitor.py` creates its inputs
  with Python `random` and derives G-SRI from synthetic components;
  `telemetry/gsri_monitor.py` is a one-shot CLI that accepts explicit
  `--reading index=value` arguments. No live supervisory bus or source
  adapter was verified. Do not display these figures as operational data.
- Current frequency: synthetic demo sampling once per second; the CLI monitor is invoked with explicit readings and has no scheduler. Proposed target: source-driven/event ingestion, 1-minute aggregation, and a window seal at 09:00 UTC.
- Telemetry sources: G-SRI circuit outputs (Circom), supervisory bus
  feeds, kernel p(doom) estimator.
- Expected behavior after planned updates: crosswalk v2 keeps the
  index-to-obligation mappings current, so an index breach must cite
  the mapped EU AI Act and DORA articles in the dossier alert text.
- Remediation: L1 on any delta worse than 0.1 for one window; L2 for
  two consecutive windows; L3 on kernel-floor loss (p(doom)_kernel
  above 0.05 percent).

### B-02 TEE, RTEE, TPM and vTPM attestation coherence loop

- Purpose: verify hardware and runtime attestation coherence and
  enclave density.
- Simulation baseline only: dossier-337 reports 52/52 enclaves and
  99.7% coherence. Repository reality: `HardwareAttestation.verify()`
  in `omni_sentinel_24h_monitor.py` returns a hard-coded `True`; the Go
  file contains a PCR byte-comparison helper but no TPM/TEE quote
  acquisition, nonce verification, signed baseline, or integration
  invoked by the monitor. PCR_MATCH is therefore NOT VERIFIED by the
  current Python loop.
- Current frequency: called once per iteration of the one-second demo loop; because the result is hard-coded TRUE, this is not an attestation polling cadence. Proposed target: attestation at measured boot, admission and release, plus risk-based periodic re-attestation and per-window roll-up.
- Telemetry sources: PCR_MATCH ratios, TEE density counters,
  transient registers.
- Expected behavior after planned updates: thresholds unchanged;
  attestation evidence joins the evidence-gated release contract, so
  a release without coherent PCR_MATCH evidence is refused.
- Remediation: a transient below 99.6 percent is L1; a failed
  PCR_MATCH is L2 and quarantines the node pending re-attestation.

### B-03 pqc_worm_logger WORM and S3 Object Lock verification loop

- Purpose: guarantee the append-only PQC Merkle-DAG audit ledger is
  tamper-evident and retention-locked.
- Simulation scaffold only: dossier-337 describes WORM/S3/PQC outcomes,
  but repository reality differs. `pqc_worm_logger.py` writes local
  `worm_batch_*.json` files; it does not call AWS S3, set bucket Object
  Lock, or read back retention metadata. `object_lock_mode` and
  `retention_period` are JSON fields, not S3 evidence. Its digest is a
  SHA-384 hex string (96 hex characters), while the legacy dossier/register
  format elsewhere says 64 hex characters (SHA-256 length); the contract
  must be corrected consistently. The `pqc_signature` field is HMAC-SHA512
  using an environment key or a default placeholder, not ML-DSA, SLH-DSA,
  or Falcon. This logger is not a Merkle-DAG implementation.
- Current frequency: local file writes occur when the in-memory batch
  reaches 10 entries; the one-second loop can therefore flush roughly
  every 10 seconds, earlier than the explicit 300-iteration checkpoint.
  No S3 verification sweep exists in the inspected code. Proposed target:
  verify immediately after each remote object write, run an hourly
  retention/root audit, and run a mandatory pre-seal verification.
- Current telemetry: local JSON payload, SHA-384 digest and placeholder
  HMAC; S3 Object Lock mode / retain-until / version ID are unavailable.
  Proposed telemetry: AWS GetObjectRetention, GetObjectLockConfiguration,
  object version ID, retention timestamp, signed manifest, recomputed
  content digest, and prior-root linkage.
- Expected behavior after planned updates: the vkFMv4 rotation draft
  (lever L-Q2027-Q2-01, PROPOSED, inert) adds a five-stage key
  rotation requiring five-of-five college quorum; until quorum the
  rotation stays inert and the loop behavior is unchanged.
- Remediation: until real S3 and signature verification are implemented,
  classify the control as NOT IMPLEMENTED / SIMULATED, not GREEN. Once
  enabled, a root mismatch, missing COMPLIANCE retention, invalid
  signature, unexpected object version, or missing chain link is L3:
  stop sealing and transmission, quarantine the batch, preserve evidence,
  page the security/on-call owner, and require independent re-verification.

### B-04 zkML proof pipeline health and liveness loop

- Purpose: keep the zero-knowledge compliance proof pipeline healthy,
  fast and live.
- Current configuration: 99.5 percent proof success record, p99
  latency 3.4 s, DI 0.929 (55th compliant window), zk-SNARK, STARK
  and SnarkPack stages, Stage C build day counter.
- Frequency: continuous, with a per-window rollup.
- Telemetry sources: proof success ratio, latency percentiles,
  liveness probes.
- Expected behavior after planned updates: unchanged; DI below 0.92
  for one window is L1.
- Remediation: liveness loss is L2 and holds the affected college
  votes.

### B-05 Supervisory Digital Twin Panels 13 to 15 stress loop

- Purpose: prove replay determinism of the supervisory digital twin
  panels.
- Current configuration: REPLAY-RB-2026-NNN bit-identical checks
  (1,510 checks in dossier-337, 9th window under the confirmed 3 m
  08 s / 3 m 07 s reference mark).
- Frequency: per window, plus a Sunday light-cycle re-verification.
- Telemetry sources: replay hashes, per-panel check counts.
- Expected behavior after planned updates: unchanged.
- Remediation: a non-identical replay is L3: freeze the release
  gate.

### B-06 Autonomous Supervisory Agent drift and containment loop

- Purpose: bound supervisory agent drift and prove containment and
  kill-switch health.
- Current configuration: delta_drift centered inside 0.1 sigma (36th
  consecutive window), kill-switch 5 of 5 with median 1.6 s,
  VoiceCommander emergency-stop interface armed.
- Frequency: continuous.
- Telemetry sources: drift sigma, kill-switch drill timings,
  containment event log.
- Expected behavior after planned updates: unchanged.
- Remediation: drift beyond 0.1 sigma is L2 with containment; a
  kill-switch median above 2.0 s is L2; both together are L3.

### B-07 OSCAL and OPA compliance-as-code drift watch

- Purpose: keep compliance artifacts and release policy in
  lockstep.
- Current configuration: OSCAL 1.2.3 at revision 1165 (delta_OSCAL
  0), 72 of 72 Rego checks passing, SSP and assessment-results
  validation per window.
- Frequency: per window and per PR that touches policy.
- Telemetry sources: delta_OSCAL, Rego pass ratio, SSP validation
  results.
- Expected behavior after planned updates: the OPA pin-fill quorum
  ticket (lever L-Q2027-Q1-01) makes policy evaluation deterministic
  and pinned; crosswalk v2 maps each control to framework
  obligations.
- Remediation: any delta_OSCAL other than 0 without a quorum record
  is L2.

### B-08 ZTAI-02 vulnerability remediation tracker

- Purpose: track zero-trust AI vulnerability remediation to closure.
- Current configuration: 50th consecutive closed window at 100
  percent; zk voting round N-79 closed at 99.6 percent, N-80 open.
- Frequency: per window.
- Telemetry sources: zk vote outcomes, finding ledger.
- Expected behavior after planned updates: unchanged.
- Remediation: an open finding past its SLA is L2; a failed zk vote
  is L3 for the affected control.

### B-09 GitOps zero-trust deployment posture loop

- Purpose: verify the Kubernetes GitOps posture stays at its
  declared state.
- Current configuration: 219 of 219 controls in declared state.
- Frequency: continuous reconciliation with a per-window rollup.
- Telemetry sources: GitOps drift reports.
- Expected behavior after planned updates: unchanged.
- Remediation: drift is auto-reverted; repeated drift inside one
  window is L2.

### B-10 Omega-GAR composite index and alert ladder loop

- Purpose: compute the governance composites and drive the alert
  level.
- Current configuration: CESI 0.562, UCSI 0.732, UCI 0.758, CDS
  0.102, Infinity Pillar 99 percent held, alert GREEN EL-1.
- Frequency: per window.
- Telemetry sources: composite calculators over the B-01 to B-09
  outputs.
- Expected behavior after planned updates: crosswalk v2 maps each
  composite to framework obligations, so an EL escalation must cite
  the mapped articles.
- Remediation: EL-2 or worse triggers the escalation annex.

### B-11 Evidence freshness monitor

- Purpose: keep dossier evidence quotes fresh at seal.
- Current configuration: evidence quote age 12 h at seal, required in
  every window.
- Frequency: per seal.
- Telemetry sources: quote timestamps.
- Expected behavior after planned updates: the export-path watermark
  coverage work package additionally requires watermark state on
  every exported artefact.
- Remediation: stale evidence at seal is L2 and forces a re-seal.

## 6. Planned updates and expected post-update behavior

| Queued update | Lever or gate | Loops affected | Expected post-update behavior |
| --- | --- | --- | --- |
| EGRC e2e CI wiring | gated on neutral PR #286 | A-01, A-03 | dispatcher PRs pass the EGRC end-to-end gate; fail-closed on red |
| Export-path watermark coverage | queued work package | B-11, A-05 | exports without watermark coverage fail preview and seal |
| Crosswalk v2 | queued work package | B-01, B-10 | index and composite alerts cite mapped EU AI Act and DORA articles |
| OPA pin-fill quorum ticket | L-Q2027-Q1-01 | A-04, B-07 | pinned, checksum-verified OPA in CI |
| vkFMv4 key rotation | L-Q2027-Q2-01, PROPOSED, inert | B-03 | five-stage rotation after five-of-five college quorum |

## 7. Verification and change control

- One work package per PR; delivery branches start fresh from main.
- The racing duplicate guard runs before any dossier work.
- Unobserved windows are never fabricated; simulated metrics are
  always labeled as placeholders.
- This register is updated by the same work package that changes a
  loop, so it never drifts from the deployed configuration.
- Racing note 2026-12-04: PR #308 and PR #309 duplicate parts of
  this register and one fabricates a dossier for an unobserved
  window with a 96-hex-character root; both must stay unmerged.

*All telemetry, indices, thresholds and identifiers in this register
are fictional simulated data from the GIEN and Omni-Sentinel
governance-simulation universe, provided as placeholders.*
