# Omni-Sentinel Monitoring, Alerting, and Application Review

| Field | Value |
| --- | --- |
| Review date | 2026-12-18 |
| Scope | Repository implementation, declared monitoring register/runbook, current PR checks |
| Evidence boundary | Repository and GitHub/Netlify metadata inspected; no production telemetry or cloud WORM/TPM service was queried |
| Status | Engineering review; not an assurance opinion, legal determination, or production-readiness approval |

> **Fictional simulation notice.** GIEN/Omni-Sentinel indices, thresholds, dossiers, attestation counts, proofs, signatures, and control results are demonstration data unless independently connected and verified. A status in a fixture or scenario is not a live observation, verified evidence, independent assurance, or regulator approval.

## 1. Executive summary

The repository contains two related but distinct things: (1) a static React supervisory console that displays dossier fixtures and (2) a Python simulation monitor. The UI does not fetch live telemetry. The Python monitor samples randomized values, returns a constant simulated PCR result, and verifies local JSON artifacts only. It is not a production monitoring service and does not connect to TPM/TEE hardware, S3, Object Lock, a PQC signer, an incident pager, or the dossier scheduler.

The normative register `OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md` describes 7 platform/delivery loops and 11 supervisory loops. Many entries are policy specifications or fictional scenario loops, not running collectors. The repository’s current Python monitor implements six local simulation activities with default intervals of 1 s, 60 s, and 300 s. No GitHub Actions `schedule` trigger was found. The register’s daily 09:00/11:00 UTC dispatcher and safety-net schedule are external scheduling claims and were not independently verified in this review.

### Headline findings

1. **Evidence-status gap (Critical):** demo fixture values are presented as GREEN/SEALED facts in the console. A visible fixture notice exists, but the dashboard should make `DEMONSTRATION DATA` the dominant status and show source/freshness on each panel.
2. **No real hardware/WORM attestation (Critical):** PCR is hard-coded to `True`; the logger writes local files, not S3; the field called `merkle_root` is a SHA-384 batch digest, not a Merkle root. Never use these outputs to release a real protected operation.
3. **Monitoring not durable/observable (High):** monitor alerts are printed, alert history is in process memory, there is no external paging or durable incident store, and process exit is the only hard stop signal.
4. **Supply-chain assurance incomplete (High):** the Debricked check previously reported “Bad installation detected” and asked for app reinstallation. GitHub reports no Debricked check on the current inspected SHA; the repository integration-settings API returned 403. Reconnection requires an organization/repository administrator in the provider UI; it cannot be completed by editing this checkout.
5. **Netlify status is a superseded deploy, not a build failure (Medium):** the current deploy log says it was skipped because a newer deploy was scheduled for the same branch. This gives no evidence of a successful Netlify build; it is also not evidence of a source/configuration build error.
6. **Current PR gate is blocked for a separate reason:** `oscal-diff` reports removed framework/control IDs relative to `main` and requires a maintainer-approved drift decision. Do not add the approval label or relax the gate without reviewing each removal and the required quorum.

## 2. Monitoring task inventory and runtime truth

Use the register (`OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md`) and response procedures (`OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md`) as the policy inventory. The following table qualifies each entry against the repository state as of this review.

### 2.1 Platform, delivery, and CI loops

| ID | Purpose / current configuration | Frequency and sources | Expected post-update behavior and remediation | Evidence status |
| --- | --- | --- | --- | --- |
| A-01 Daily dossier dispatcher | Produce one 24-hour dossier ending at 09:00 UTC. The register names an external scheduler; no matching cron/schedule is in `.github/workflows`. | Declared daily at 09:00 UTC; sources are Git state, prior dossier, and work-package ledger. External scheduler execution was not inspected. | After EGRC end-to-end wiring, require its gate before merge. If missing by 11:00 UTC, check the safety net; repair only missing delivery legs and never claim a not-yet-closed window. | Declared external schedule; not repository-verified or live-observed. |
| A-02 Dossier safety-net chain | Verify delivery across GitHub, Notion, Drive, and Knowledge. The scheduler IDs/slot limits in the register are external state. | Declared daily 11:00 UTC; sources: GitHub, Notion, Drive, Knowledge. No local cron implementation found. | Ensure one valid next task; create/repurpose only through the authorized scheduler, check active count, preserve existing paused tasks, and repair only missing channels. | External scheduler is not accessible in this review. |
| A-03 CI trust gates and PR quality | `.github/workflows/gien-trust-gates.yml` runs determinism, crosswalk, OSCAL drift, reproducible-build, and Playwright jobs. | On push and PR; GitHub Actions results and checked-out repository inputs. | A red required check blocks merge. OSCAL removals require documented maintainer review; passing sibling checks do not waive a failed gate. | Repository-implemented; latest inspected PR run has `oscal-diff`/`release-gate` failure. |
| A-04 Pre-commit/policy bootstrap | `.pre-commit-config.yaml` runs staged-file hooks. OPA pin proposal is separately governed; policy runtime pin-fill remains a proposal/approval workflow. | Per commit attempt and applicable CI; hook output and checked-in configuration. | Hook failure blocks the commit. Keep OPA fail-closed until version/checksum are quorum-approved; do not execute unverified downloads. | Repository config exists; no claim that a policy service runs continuously. |
| A-05 Deploy health | `netlify.toml` uses `base = "next-app"`, `npm ci && npm run build`, and publishes `.next`; `next.config.js` pins Turbopack root to `next-app`. Vercel preview is separately configured by the Vercel project. | On PR/merge as configured by providers; deploy status and build log. | Require a completed deployment before claiming preview health; classify skipped/superseded separately from build/config failures. Validate watermark coverage before export release. | Prior Netlify deploy `6b2534b194b661bb1967a44b` was skipped because a newer deploy was scheduled on the same branch. The local `next-app` production build now passes with deterministic lockfile install; a fresh provider deployment is still required to verify the Netlify race and deploy contexts. |
| A-06 Branch hygiene / duplicate guard | Compare delivery branch, PRs, artifact window and root format. Mostly an operator procedure, not a continuous service. | Per work package; Git refs, open PR list, timestamps, artifact manifests. | Do not merge a claimed duplicate or unobserved-window artifact. Require fresh branch and explicit review when a delivery lane is occupied. | Manual operating control; no persistent automated guard beyond relevant CI checks. |
| A-07 Knowledge baseline | Record merged work in the durable Knowledge ledger. | Per delivery/turn; Knowledge bullets and work-package ledger. | Add one uniquely anchored entry and verify it exactly once after merge. | Manual task, not a running poller. |
| C-01 Cross-channel delivery verification | Safety-net procedure verifies GitHub, Notion, Drive, and Knowledge and prevents duplicate/partial delivery. | Declared at each daily safety-net turn; these channels are named as sources. | Compare artifact identity/window across channels; report missing, stale, conflicting, or duplicate legs explicitly; never infer delivery from a local file. | In the register/runbook only; channel scheduler/MCP evidence was not inspected. |

### 2.2 Supervisory loops (B-01 through B-11)

These are the register’s scenario and control specifications. Only the indicated parts of B-01/B-02/B-03 are exercised by `omni_sentinel_24h_monitor.py` and `pqc_worm_logger.py`; all values remain simulated.

| ID | Purpose and current configuration | Frequency / telemetry sources | Post-update expected behavior / remediation | Runtime qualification |
| --- | --- | --- | --- | --- |
| B-01 G-SRI/systemic risk | Track S_sys, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII, A-SRI, P-SRI, p(doom), drift and OSCAL deltas. Simulation thresholds in the register are scenario values. | Register: continuous sampling, 24-hour window seal at 09:00 UTC; circuit/bus/kernel sources are intended sources. Python monitor samples every 1 s by default and calculates G-SRI from randomized inputs plus randomized latency. | Crosswalk v2 should attach reviewed obligation references. One worsening window: L1; two consecutive windows: L2/hold affected review; loss of kernel floor: L3/fail closed, page, re-seal after clean windows. | No real circuit/bus/kernel input is connected; the random score is not comparable to the dossier fixture. |
| B-02 TEE/RTEE/TPM/vTPM | Attestation coherence and measured-boot PCR_MATCH. Dossier/register counts and thresholds are placeholders. | Register says continuous/per-window; declared sources are PCR_MATCH, density counters, transient registers. Python loop checks once per sample but `HardwareAttestation.verify()` always returns `True`. | In production, require a fresh nonce-bound quote, verified certificate/revocation chain, expected PCR policy, verifier identity/version, and independent evidence. Mismatch: quarantine affected node and block release; require valid re-attestation before restore. | No physical quote or PCR comparison exists; `PCR_COHERENCE_FLOOR` is validation/config only. A constant `True` cannot detect mismatch. |
| B-03 PQC/WORM/S3 Object Lock | Append-only evidence and retention integrity. Register describes hourly S3 Object Lock verification and ML-DSA/SLH-DSA/Falcon signatures. | Register: continuous append, hourly verification, seal at 09:00 UTC; intended sources are signature blocks, root chain, and Object Lock metadata. In code, sample events append to an in-memory batch, commit defaults to 300 s, and local verification defaults to 300 s. | Only an independent cloud readback of object version, compliance-mode retention metadata, verified signatures/key status, and chain continuity may support a production claim. Mismatch: stop seal/transmission, preserve last verified head, page response owner. | `pqc_worm_logger.py` writes local JSON. It marks lock metadata simulated; “merkle_root” is SHA-384 over one canonical batch, HMAC-SHA512 uses a demo fallback secret, and no S3/PQC/Merkle DAG exists. |
| B-04 zkML proof pipeline | Success, latency, liveness and DI. All dossier figures are fixtures. | Register: continuous/per-window; intended proof success, p99 latency, liveness probes. | Hold affected promotion/votes on sustained failure; rollback only the failing stage under controlled review; verify metrics against an independently defined test window before de-escalation. | No proof pipeline poller or verifier is connected in the Python monitor. |
| B-05 Digital Twin replay | Deterministic replay of panels 13–15. | Register: per window and Sunday recheck; replay hashes and check counts. | Non-identical replay freezes release; retain input snapshot and diff, reproduce against pinned versions, then require one full clean window. | Dossier fixtures display replay outcomes; no replay runner is wired into the monitor. |
| B-06 Supervisory agent drift/containment | Bound drift and containment/kill-switch response. | Register: continuous; drift sigma, drill timings, containment logs. | Drift/latency breach triggers scoped containment and human review; combined critical breach blocks promotion. Resume only via authorized, audited recovery. | No production agent, kill-switch service, or real emergency-stop control is called by this app. |
| B-07 OSCAL/OPA drift | Keep crosswalk and policy artifacts in sync. | Register: each window and policy PR; delta_OSCAL, Rego results, SSP validation. CI performs crosswalk validation and base/head OSCAL diff per PR. | Pin policy engine/bundle digest with quorum, default deny on stale/missing/unknown evaluation, and keep the drift gate blocking until the reviewed change is approved. | CI validation is real; policy status in dossier is not live. Current PR #319 gate flags removed controls/regimes. |
| B-08 Vulnerability remediation | Track findings and SLA closure. | Register: per window; finding ledger and vote outcomes. No repository cron collector for this loop. | A finding past SLA blocks affected control; require a tracked owner, due date, verification evidence and closure review. | No live finding feed is consumed by the dashboard. External analyzer availability is incomplete (see section 3). |
| B-09 GitOps posture | Compare declared Kubernetes state and deployed cluster state. | Register: continuous reconciliation/per-window; intended GitOps drift feed. | Reconcile authorized drift; repeated drift escalates and blocks affected promotion; keep the evidence window/source visible. | No Kubernetes/GitOps telemetry integration is connected to this app. |
| B-10 Composite alert ladder | Derive EL level from B-01 through B-09 outputs. | Register: per window; composite calculators over other loops. | Cite versioned rule and source evidence, preserve alert history, and escalate EL-2+ under the documented ladder. | Fixture labels only; there is no connected composite collector or durable alert service. |
| B-11 Evidence freshness / watermark | Enforce evidence quote age and watermark coverage for exports. | Register: per seal; timestamps and export watermark state. | Stale/missing evidence or an unwatermarked export blocks seal/export and requires fresh evidence and a re-run. | CI E2E covers selected watermark UI invariants; no live freshness feed or export watermark service is connected. |

### 2.3 Implemented Python simulation loop cadence

`omni_sentinel_24h_monitor.py` uses a monotonic scheduler and reads intervals from environment variables. Defaults below are source-code defaults, not proof that a daemon is deployed or currently running.

| Activity | Default | Input/source | Failure behavior |
| --- | --- | --- | --- |
| Sample synthetic telemetry and evaluate alert state | Every 1 s (`MONITOR_INTERVAL`) | Randomized TelemetrySnapshot, random G-SRI, constant simulated PCR result, last local-artifact status | Prints alert/reason; worsening transitions are immediate; downgrade needs two clean cycles plus human acknowledgement. |
| Checkpoint log | Every 60 s (`CHECKPOINT_INTERVAL`) | G-SRI, PCR placeholder and alert level | Writes console output only. |
| Commit accumulated event batch | Every 300 s (`BATCH_INTERVAL`) | In-memory events → local JSON file | Write failure is logged and the simulated integrity state is marked failed. |
| Verify newest local batch | Every 300 s (`VERIFY_INTERVAL`) | Local `worm_batch_*.json` metadata and recomputed SHA-384 digest | Missing/invalid/mismatched artifact fails local simulation verification. |

A RED result returns process exit code 2. This is not equivalent to disabling a real workload or paging on-call. A process exception returns 1. Console records and the in-memory alert history are not a durable incident record. Ensure this demo monitor is never deployed as the only production control.

## 3. CI, deployment, and dependency scanning status

### Netlify

At the inspected PR head, failing Netlify contexts were `Header rules`, `Pages changed`, `Redirect rules`, and `deploy/netlify`. The linked deploy log said only `Deploy skipped` because a newer deploy was scheduled for the same branch; it provides no build result. The first three contexts expose no diagnostic text and the superseding deploy's completion was not verified. The build contract now uses `npm ci` and pins Turbopack root to `next-app`; a local production build passed. This addresses reproducibility and the detected multi-lockfile root warning, but does not by itself prove the provider-side race is resolved. The newly triggered Netlify deployment must complete for the current commit and the required Netlify checks must be re-read before claiming deploy health.

### Dependency scanning

The most recent historical Debricked status exposed in the PR review reported **“Bad installation detected”** and directed an administrator to reinstall the GitHub app. On the current inspected SHA (`0bd19867255be91af337d47b5f058a8508f73cdb`), GitHub status metadata has no Debricked vulnerability-analysis context; the check is not reconnected/observed. GitHub’s repository automated-security-fixes and vulnerability-alerts endpoints both returned HTTP 403 (`Resource not accessible by integration`), so this agent cannot manage repository security settings or GitHub App installations. The GStraccini dependency-change check is green, but it is not a vulnerability scanner. CodeQL and DeepSource Shell were green; Qlty reported “2 blocking issues, including 2 vulnerabilities” without package/CVE details in the status output. A local `npm audit` after deterministic install of `next-app` reports 15 advisories (6 moderate, 6 high, 3 critical), including the Vitest/Vite toolchain; several suggested fixes are major upgrades. These findings have not been remediated or correlated to provider finding IDs. No vulnerability should be marked resolved without reviewed upgrades and a fresh scan.

**Required reconnection action:** a repository/organization administrator must follow Debricked’s “bad installation” recovery flow: [Debricked GitHub integration](https://docs.debricked.com/tools-and-integrations/integrations/github#uninstallation), remove/reinstall or reauthorize the GitHub App for `OneFineStarstuff/OneFineStarstuff.github.io`, then push a new commit or manually rerun analysis. Verify the next commit has a completed vulnerability-analysis status and a report tied to the same SHA before treating scanning as active. Do not paste tokens or secrets into chat.

### Current PR gate

At the inspected head, the internal CI run passed determinism, crosswalk validation, reproducible build, E2E, and other repository checks, while `oscal-diff` and dependent `release-gate` failed. The OSCAL job reported multiple removed regimes/control IDs compared with base and says maintainer review plus the `oscal-drift-approved` label are required. This is a substantive compliance-crosswalk drift, not a deployment or dependency-scanner failure. Keep the gate red until a reviewer decides whether to restore mappings or approve specific intentional removals through the repository’s quorum process.

## 4. Critical application review

### Evidence and governance integrity

- The React console renders `DOSSIER_351` and `EVIDENCE_351` imported fixtures; there is no telemetry API or backend in the viewed UI flow. “Current fixture” is stated, but the dashboard’s GREEN cards and dossier metrics can still be mistaken for current operational observations.
- The role selector is a presentation filter. `App.tsx` stores role in component state, with no authentication, server-side authorization, tenant boundary, or permission checks. Hiding hashes/notes is not access control. Do not put restricted evidence in the client bundle if this becomes multi-user or production.
- The briefing says the Merkle inspector is an “inspector,” but evidence hashes/signatures are strings in fixtures. Recompute or cryptographically verify them from canonical inputs before exposing a `VERIFIED` state; retain algorithm, verifier version, source ref and result.
- The dashboard fixture can diverge from the briefing version: centralize the snapshot selector and make every view/export state its snapshot ID and timestamp.
- Compliance is an illustrative reference, not a verified compliance assessment. The app needs obligation applicability, source citation/version/date, control owner, evidence and limitations at row level before any control conclusion.

### Reliability, operations, and performance

- No production datasource, freshness service, alert queue, incident store, on-call router, health endpoint, or deployment rollback controller is wired into the reviewed UI.
- `AlertingEngine.history` and output are process-local; restarts erase history. Add durable append-only event storage and delivery acknowledgements before any incident workflow is represented as operational.
- The static table layouts need horizontal-overflow handling and responsive navigation testing. Add per-chart/table textual alternatives, visible source/freshness metadata, and non-color status cues.
- The Python monitor uses `random` for both inputs and G-SRI; its output is intentionally nondeterministic. Keep it separate from deterministic fixture evidence and from production alerts.
- A hard-coded fallback HMAC key is present in the demo logger. Its explicit simulation label is helpful, but a production mode must fail closed if no secret-management-backed key/signer exists; never reuse the fallback or report it as PQC.
- The local verifier checks only the newest candidate’s simulated metadata/digest, does not verify a signature, previous-root continuity, bucket version, retention deadline, or cloud readback, and trusts locally writable files. Treat success as “local fixture internally consistent,” not immutability or authenticity.

### UX, accessibility, and product clarity

- The global banner combines `TOP SECRET // SUPERVISORY EYES ONLY` with a fictional-simulation notice. Since the app has no authentication or access controls, the classification wording can falsely imply confidentiality enforcement. For a public demonstration, replace it with a clear `DEMONSTRATION DATA` label; reserve security classifications for a governed classification/access-control scheme.
- Make `DEMONSTRATION DATA` and the absence of connected sources persistent in the global shell, not only in a footer/disclaimer. Each metric should show source, observed time, window, age, verifier and evidence state.
- On every page provide an explicit data mode (`DEMONSTRATION`, `CONNECTED / OBSERVED`, `VERIFIED`) and a consistent explanation of what would change the status. Never show “approved” or “independently assured” without traceable reviewer evidence.
- Tables should have a caption, scoped column headers, keyboard-operable controls, focus-visible styles, and a stacked/mobile alternative. Ensure icon-only actions have accessible names and modal focus is trapped/restored.
- Offer alert history as a first-class page with severity, timestamps, acknowledgement/resolution trail, evidence links and export manifest; do not rely on transient toast/log output.
- Replace the long chronological prose in About with concise “What is connected / what is simulated / limitations” sections and a versioned release/evidence page.

## 5. Probing questions for the next design/release review

### Scope and ownership

1. Which deployed environment is authoritative for operational status: Vercel, Netlify, or both? Who owns each provider and the duplicate-deploy policy?
2. Is Omni-Sentinel strictly a demonstration, or is any service expected to act on real infrastructure? If real actions are in scope, what backend, identity provider, tenant model, and accountable operator roles are approved?
3. Who owns each alert family, and what are response/acknowledgement SLAs, escalation paths, maintenance windows, and incident severity definitions?

### Evidence and monitoring

4. What system produces each G-SRI input and metric definition? What are its units, aggregation window, uncertainty, clock source, freshness SLO, threshold version, and immutable evidence reference?
5. Which attestation provider supplies nonce-bound TPM/TEE quotes? Who verifies signatures, cert chains/revocation, expected PCR measurements, freshness, and verifier identity? What is the quarantine and controlled recovery mechanism?
6. Is `pqc_worm_logger` intended to remain a local simulation or become a production evidence service? If production, which account/bucket, compliance retention mode/duration, object-versioning policy, key-management boundary, independent readback identity, and deletion/legal-hold process are required?
7. What constitutes a valid signature and chain link? Who owns keys, rotation, compromise response, algorithm migration, independent verification, and backup/restore drills?
8. Which outputs are allowed to block releases or invoke containment? What is the authorized human approval, idempotency, audit, rollback and fail-safe path for each?

### Product and risk

9. Which roles are real authenticated principals versus demo views? Which evidence must be hidden server-side, and what is the lawful basis/retention policy for any personal or sensitive data?
10. What are the most frequent operator tasks? Which dashboard tiles actually support a decision, and which are decorative or scenario-only?
11. What screen sizes, assistive technologies, locales and keyboard-only workflows are supported and tested?
12. How large are expected telemetry/event histories, what freshness/latency SLOs apply, and should high-volume charts use server aggregation, pagination or streaming?
13. What exactly are the two Qlty vulnerability IDs/packages and severities? Which dependency manifests/lockfiles are in production scope and who accepts residual risk?
14. Should removing any framework/control mapping be allowed, and what minimum reviewer quorum, legal/compliance review, migration record and regression test must precede approval?

## 6. Prioritized improvements

| Priority | Improvement | Acceptance evidence |
| --- | --- | --- |
| P0 | Restore Debricked GitHub App and verify analysis on a new SHA; retrieve Qlty vulnerability identifiers and determine fixability. | Completed scanner check tied to exact commit; findings list with package/version/advisory, severity, owner and disposition. |
| P0 | Resolve OSCAL drift in PR #319 without bypassing the gate. | Diff-by-regime/control reviewed; mappings restored or intentional deletion record approved via quorum; `oscal-diff` and release-gate pass. |
| P1 | Make demo/live/evidence-state labels persistent and consistent across dashboard, briefing, compliance, drill views and exports. | UI tests prove fixture labeling and provenance metadata are always present; `VERIFIED` requires verifier evidence. |
| P1 | Define versioned typed telemetry and evidence contracts with freshness, missing/stale/partial states, provenance, and source adapters. | Contract tests cover missing, stale, invalid, disputed, source mismatch and threshold version. |
| P1 | Replace UI-only role filtering with authenticated server authorization before any protected data/action is connected. | Negative and positive authorization tests for every resource/action; audit records for denials. |
| P1 | Establish a durable incident/alert service and notification delivery with retry, deduplication, acknowledgement and resolution history. | Integration test for alert lifecycle, retries, duplicate suppression, outage and recovery. |
| P2 | Decide one explicit Vercel/Netlify deploy contract; use lockfile-based install and document provider ownership; distinguish skipped deployments from failures. | A non-superseded deploy completes from the target branch and exposes build logs/preview smoke evidence. |
| P2 | Build accessibility and responsive smoke tests for all current routes and exports; refactor About page narrative into operator-focused content. | Keyboard and screen-reader checks, mobile table/nav checks, export content parity tests. |

## 7. Evidence and limitations of this review

- Repository snapshot/branch: `v0/sentinel-supervisory-evidence`, SHA `0bd19867255be91af337d47b5f058a8508f73cdb`.
- Inspected implementation: `omni_sentinel_24h_monitor.py`, `pqc_worm_logger.py`, `.github/workflows/gien-trust-gates.yml`, `netlify.toml`, `webapp/src/App.tsx`, dashboard, briefing, compliance and drill pages, and the monitoring register/runbook.
- GitHub API access to repository security settings returned 403. No GitHub App installation, Dependabot setting, Debricked account, Netlify account configuration, cloud object, TPM quote, signing key, production host, or external scheduler state was changed or verified.
- Netlify deploy details inspected: `https://app.netlify.com/projects/onefinestarstuff/deploys/6b253a56da778ac329f1f611` — it was skipped because a newer same-branch deploy was scheduled.
- No assertion here should be read as production monitoring, successful production WORM retention, hardware attestation, cryptographic proof verification, legal compliance, or independent assurance.
