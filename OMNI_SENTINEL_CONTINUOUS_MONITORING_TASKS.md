# Omni-Sentinel Continuous Monitoring and Alerting Task Register

| Field | Value |
| --- | --- |
| Document ID | OMNI-REG-MON-001 |
| Work package | WP-137; correction WP-200; reviews 2026-12-28, 12-30 |
| Edition | 1.4, 2026-12-30 |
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

- Class A, platform and repository loops: real automation whose
  configuration is inspectable in this repository and in the
  scheduling layer.
- Class B, simulated supervision loops: the fictional Omni-Sentinel
  telemetry and control loops that the daily dossiers report on.
  All values are placeholders by design.
- Class C, delivery assurance loops: the cross-channel verification
  and duplication guard protecting the four delivery channels.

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
- Current configuration: two enabled Grok daily dispatchers,
  "330#" (task 3c7f68de-51df-4d4d-b7b7-96c6532159ce) and "329#"
  (task 97dbc6e8-588e-4ddb-a186-2b7ed9570875). Observed 2026-12-21:
  both were enabled with nextRun stuck at 2026-12-04 17:30 UTC
  (00:00 Asia/Yangon), which is before the 09:00 UTC window close.
  WP-200 moved both to daily 09:00 UTC, effective 2026-12-22
  09:00 UTC. As observed on main 2026-12-30, dossiers
  GIEN-DOSSIER-2026-356 through GIEN-DOSSIER-2026-363 are filed for
  the windows ending 2026-12-22 through 2026-12-29; the next
  dispatcher slot is 2026-12-30 09:00 UTC. The older register ID
  ee980045 was not in the live
  list and is not current configuration. Both dispatchers remain
  enabled; that duplicate is recorded, not silently paused.
  Prompts were not rewritten.
- Frequency: daily at 09:00 UTC; a run may start up to 60 min late.
- Telemetry sources: repository git state, prior dossier baseline
  block, work package ledger.
- Expected behavior after planned updates: cadence unchanged. Once
  the e2e EGRC CI wiring lands (gated on neutral PR #286), the
  dispatcher PR must also pass the EGRC end-to-end gate before merge.
- Remediation: if the dossier is missing by 11:00 UTC, the Class C
  safety net (A-02) verifies and repairs only the missing legs.

### A-02 Dossier safety-net chain

- Purpose: guarantee each daily dossier is verified on all four
  channels even when a dispatcher leg fails.
- Current configuration: one-time scheduled tasks named "Dossier-NNN
  safety net (one-time)" firing at 11:00 UTC each day. Active slot
  limit is 5 (scheduled plus paused); when create hits the limit, the
  oldest fulfilled one-time slot is repurposed via update. Observed
  2026-12-04: a one-time task in status completed is terminal and
  cannot be resumed (invalid transition completed to scheduled).
- Frequency: daily at 11:00 UTC, one chain link per closed window.
- Current configuration, added 2026-12-21: one-time safety net
  "Dossier-356 safety net" (task 75325385-40b3-4ac5-bd74-617170413c44),
  scheduled for 2026-12-22 11:00 UTC. It checked main for
  GIEN-DOSSIER-2026-356 and filed that closed window only if the
  file was missing. It must not file a later window. The 356 link is
  closed because GIEN_Daily_Dossier_2026-12-22.md is on main; later
  links follow the active-slot pattern above.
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

### A-03 CI trust gates and PR quality loop

- Purpose: keep every PR lint-clean and trust-gated before merge.
- Current configuration: GitHub Actions workflows for lint, Deno
  check, markdownlint, the path-scoped gien-platform CI and the
  repository trust gates. The earlier PR #286 parsing-failure note
  is historical and must not be treated as current state. For the canonical main commit
  56d8aa9be2e9e1fb1efebc903c85a971224762cd (2026-12-21, WP-199),
  representative push-event checks succeeded:
  [gien-trust-gates](https://github.com/OneFineStarstuff/OneFineStarstuff.github.io/actions/runs/50845635340),
  [lint workflow](https://github.com/OneFineStarstuff/OneFineStarstuff.github.io/actions/runs/50845635302),
  [Python CI](https://github.com/OneFineStarstuff/OneFineStarstuff.github.io/actions/runs/50845635406),
  [Deno](https://github.com/OneFineStarstuff/OneFineStarstuff.github.io/actions/runs/50845635298)
  and [Sentinel Governance Gates](https://github.com/OneFineStarstuff/OneFineStarstuff.github.io/actions/runs/50845635444).
  The 2026-12-18 snapshot (45afcd32) is historical. These commit-associated results
  do not establish that every external quality provider,
  pull-request head or deployment target passed.
- Frequency: per push and per PR.
- Telemetry sources: workflow run results, check runs on the head
  commit.
- Expected behavior after planned updates: each pull-request head is
  evaluated independently; main-commit success does not substitute
  for pull-request checks. Pending EGRC end-to-end wiring remains a
  separate work package and is not inferred from this CI snapshot.
  Mandatory red checks continue to block merge.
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
- Current configuration: deploy previews on PRs, production deploy on
  merge to main.
- Frequency: per PR and per merge to main.
- Telemetry sources: deploy status, build logs.
- Expected behavior after planned updates: watermark coverage
  landed in WP-176 (per-page PDF watermark and CSV disclaimer).
  A remaining deploy-netlify failure is still owned by open PR #166
  and is not treated as fixed.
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
- Current configuration: unique-anchor edits to the projects
  Knowledge topic after each merged PR, re-including the anchor
  text so the anchor stays unique.
- Frequency: per turn.
- Telemetry sources: Knowledge bullets, work package ledger.
- Expected behavior after planned updates: unchanged.
- Remediation: a missing bullet is a repair leg, added by the next
  verification turn.

## 4. Class B, simulated supervision loops

Historical simulated example from dossier-337 only (window
2026-12-02 09:00 to 2026-12-03 09:00 UTC). These values are not current configuration or production telemetry. For the latest canonical main-branch
simulation baseline, consult the newest merged daily dossier.
A later simulated dossier still does not establish production
measurements. The loops and thresholds below are a simulation
contract, not evidence of live operation.

### B-01 Systemic-risk index poller

- Purpose: maintain the GIEN systemic-risk index family that anchors
  every dossier: S_sys, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII,
  A-SRI, P-SRI, p(doom), p(doom)_kernel, delta_drift, delta_OSCAL.
- Historical simulated example: the Sentinel v2.4 supervisory bus aggregates
  the indices over the 24 h window ending 09:00 UTC with 0.1 step
  granularity. Last sealed values: G-SRI 24.3 (49th improving of the
  last 50), S_sys 0.160, p(doom) 0.05 percent at the kernel floor.
- Frequency: continuous sampling, windowed seal at 09:00 UTC.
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
- Historical simulated example: 52 of 52 enclaves attested at 99.7 percent;
  density record 19th window at 99.6 percent or better; PCR_MATCH is
  required on every measured boot chain; zero transients expected.
- Frequency: continuous, with a per-window rollup.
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
- Current configuration: the checked-in `pqc_worm_logger.py` is a
  local simulation only. It writes local JSON, computes a canonical
  SHA-384 batch digest and creates a demo HMAC-SHA512 tag marked
  `SIMULATED_NOT_PQC`. Its Object Lock fields are simulated metadata
  (`object_lock_metadata_simulated=true`,
  `storage_mode=local_simulation`). The implementation
  does not connect to S3, does not implement S3 Object Lock, does
  not create a Merkle-DAG, and does not generate a FIPS PQC signature.
  Status: `PRODUCTION_WORM_UNVERIFIED`. S3 Object Lock and PQC
  signing are target-state requirements, not deployed configuration.
- Frequency: local simulation batches commit according to the
  configured threshold. Continuous cloud append, hourly Object Lock
  verification and 09:00 UTC production sealing are target-state
  cadences; no cloud execution evidence is recorded here.
- Telemetry sources: local JSON simulation artifacts, logger source
  and regression tests. No cloud retention receipt or independent
  PQC signature-verifier output is connected to this implementation.
- Expected behavior after planned updates: a separate production
  adapter must retrieve provider-side bucket identity, Object Lock
  mode and retention data, and independently verify signatures plus
  reproducible Merkle inclusion/consistency proofs before any
  production assertion is promoted to VERIFIED.
- Remediation: any dossier or report that repeats production WORM,
  Merkle-DAG or FIPS-signature claims without provider-side and
  independent verification evidence is marked UNVERIFIED. Hold any
  release decision that depends on those assertions; a local file
  write is not proof of a cloud WORM commit.

### B-04 zkML proof pipeline health and liveness loop

- Purpose: keep the zero-knowledge compliance proof pipeline healthy,
  fast and live.
- Historical simulated example: 99.5 percent proof success record, p99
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
- Historical simulated example: REPLAY-RB-2026-NNN bit-identical checks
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
- Historical simulated example: delta_drift centered inside 0.1 sigma (36th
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
- Historical simulated example: OSCAL 1.2.3 at revision 1165 (delta_OSCAL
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
- Historical simulated example: 50th consecutive closed window at 100
  percent; zk voting round N-79 closed at 99.6 percent, N-80 open.
- Frequency: per window.
- Telemetry sources: zk vote outcomes, finding ledger.
- Expected behavior after planned updates: unchanged.
- Remediation: an open finding past its SLA is L2; a failed zk vote
  is L3 for the affected control.

### B-09 GitOps zero-trust deployment posture loop

- Purpose: verify the Kubernetes GitOps posture stays at its
  declared state.
- Historical simulated example: 219 of 219 controls in declared state.
- Frequency: continuous reconciliation with a per-window rollup.
- Telemetry sources: GitOps drift reports.
- Expected behavior after planned updates: unchanged.
- Remediation: drift is auto-reverted; repeated drift inside one
  window is L2.

### B-10 Omega-GAR composite index and alert ladder loop

- Purpose: compute the governance composites and drive the alert
  level.
- Historical simulated example: CESI 0.562, UCSI 0.732, UCI 0.758, CDS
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
- Historical simulated example: evidence quote age 12 h at seal, required in
  every window.
- Frequency: per seal.
- Telemetry sources: quote timestamps.
- Expected behavior after planned updates: the export-path watermark
  coverage work package additionally requires watermark state on
  every exported artefact.
- Remediation: stale evidence at seal is L2 and forces a re-seal.

## 5. Planned updates and expected post-update behavior

| Queued or landed update | Lever or gate | Loops affected | Expected post-update behavior |
| --- | --- | --- | --- |
| Dispatcher clock | WP-200, done 2026-12-21 | A-01, A-02 | daily runs at 09:00 UTC; 356 safety net at 2026-12-22 11:00 UTC |
| Dossier schedule review | edition 1.4, 2026-12-30 | A-01, A-02 | see note 1 |
| EGRC e2e CI wiring | still gated on open PR #286 | A-01, A-03 | dispatcher PRs pass the EGRC end-to-end gate; fail-closed on red |
| Export-path watermark coverage | WP-176, landed 2026-12-13 | B-11, A-05 | exports carry the disclaimer and the PDF watermark |
| Crosswalk v2 | WP-181, landed 2026-12-14 | B-01, B-10 | 18-regime catalog with a sealed-corpus provenance block |
| OPA pin-fill quorum ticket | L-Q2027-Q1-01, opened WP-185; pin file still empty | A-04, B-07 | pinned, checksum-verified OPA only after the quorum PR |
| vkFMv4 key rotation | L-Q2027-Q2-01, PROPOSED, inert | B-03 | five-stage rotation after five-of-five college quorum |

Note 1: windows 356 to 363 were filed on main; the 356 safety net closed; the
next dispatcher slot is 2026-12-30 09:00 UTC.

## 6. Verification and change control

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
