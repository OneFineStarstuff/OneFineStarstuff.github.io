# OneFineStarstuff.github.io — GIEN Governance Mesh & Omni-Sentinel Stack

The governance and delivery repository for the **GIEN** planetary governance
mesh (Phase VI-δ → Epoch I–II → Ω-GAR) and the **Omni-Sentinel** enterprise AI
governance stack (Sentinel v2.4, Omni-Sentinel v4.0, Unified Supervisory
Control Plane v3.0).

> **Fictional simulation notice.** GIEN and Omni-Sentinel are a governance
> simulation. All telemetry, drills, filings, and indices in this corpus are
> simulated data.

## What lives here

- **Daily supervisory dossiers** — one canonical package per completed
  09:00 UTC window. Latest canonical closed-window file on `main` as of
  2026-12-29: [GIEN_Daily_Dossier_2026-12-29.md][dossier-363]
  (GIEN-DOSSIER-2026-363, WP-214). Earlier 2026-12-27 window companions: the
  [extended supervisory edition][dossier-361-ext]
  (GIEN-DOSSIER-2026-361-EXT; adds regulatory analysis and repository
  observations without replacing the canonical record) and the
  [regulator briefing summary][briefing-361]. Only merged main-branch dossiers
  are canonical. Reference dossier and corrigendum:
  [GIEN_Daily_Dossier_2026-12-18.md][dossier-352] (GIEN-DOSSIER-2026-352) and
  the [dossier-352 evidence corrigendum][corrigendum-352], which clarifies the
  FIPS algorithm mapping and the local-only PQC/WORM implementation boundary.
  Historical repository/CI reconciliation:
  [GIEN_Daily_Dossier_2026-12-05_R1.md][dossier-352-r1]; this reconciliation
  applies to the 2026-12-05 dossier only.
- **Governance dashboard prototype** — gien-platform/ is a React 18,
  TypeScript and Vite application for the fictional supervisory simulation. CI
  builds the app and smoke-tests Vite; this does not establish a live
  supervisory system or regulatory certification.
- **Schema-first Governance Telemetry API** — `api/` with an OpenAPI 3.1
  schema of record and a drift gate (WP-087 control C1)
- **Governance artifacts** — OSCAL 1.1.2 catalogs, OPA/Rego release gates,
  TLA+ containment specs, Circom G-SRI circuits and a local PQC/WORM simulation
  logger. Production cloud retention and PQC signing are not implemented by
  that logger.
- **Architecture and implementation guidance** — the current 2026–2035 master
  blueprint is
  [SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035.md][blueprint]
  (OMNI-REP-BLUEPRINT-001, WP-168); it complements the earlier detailed
  architecture and dashboard design documents.
- **Continuous monitoring register** —
  [OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md][monitoring-tasks] (WP-137)
  catalogs looping monitoring and alerting tasks, cadence, telemetry sources,
  post-update behavior and remediation ladders.
- **Edition 2 monitor and local simulation logger** — omni_sentinel_24h_monitor.py
  implements T1–T6 scenario loops with 1-second sampling, 60-second
  checkpoints, and 300-second batch and verification defaults. Synthetic G-SRI
  and PCR values are not production telemetry. pqc_worm_logger.py writes local
  JSON with a SHA-384 batch digest and demo HMAC tag; it does not implement S3
  Object Lock, a Merkle-DAG, or a FIPS PQC signature. Regression tests cover
  these simulation semantics.
- **CI trust and knowledge backbone plan** —
  [GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md][backbone-plan]
  - **Edition 2 (WP-153):** [GIEN_BACKBONE_PLAN_EDITION2.md][backbone-ed2]
    adds the validated EUR-Lex source register, the repository gap analysis,
    six named CI/CD gates with owners, the one-lever-per-quarter rollout, and
    the constitutional architecture recommendations for the 2026-2035 and
    2035-2100+ epochs.
  (WP-137, landed via WP-143) maps evidence gates and implementation work to
  the EU AI Act and DORA. Legal applicability and dates must be checked
  against current law and the entity's jurisdiction.
- **Documentation suite guide** —
  [GIEN_OMNI_SENTINEL_DOCUMENTATION_SUITE_GUIDE.md][suite-guide] (WP-141)
  defines audience layering, evidence provenance and fictional-versus-real
  separation.
- **Monitoring runbook** — [OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md][runbook]
  (WP-145) defines detection, triage, containment, remediation, verification
  and escalation. Its simulation playbooks must not be represented as live
  production monitoring.
- **Platform features and implementation plan** —
  [OMNI_SENTINEL_PLATFORM_FEATURES_AND_IMPLEMENTATION_PLAN.md][platform-plan]
  (WP-157, OMNI-PLAN-OSA-001) consolidates the monitoring and alerting task
  summary with the telemetry-source matrix (G-SRI index family, TEE/TPM
  PCR_MATCH, pqc_worm_logger verification and its local-simulation boundary),
  prioritizes dashboard and governance features by domain with an
  implementation order, and specifies the DORARiskMonitor,
  ComplianceRegulatoryMatrixPage (OSCAL 1.2.3 path), PromptArchitect, EAIP and
  reporting build-out with data models, integration guidance and the 2026-2035
  roadmap.
- **Dossier template pack** — [GIEN_DAILY_DOSSIER_TEMPLATE_PACK.md][dossier-pack]
  (WP-149) contains the Markdown template, JSON schema, manifest template,
  simulated example and audience guidance.
- **PQC standards addendum** — [GIEN_PQC_STANDARDS_ADDENDUM.md][pqc-addendum]
  (WP-151) describes FIPS 203/204/205, parameter sets, crypto-agility and
  migration. It distinguishes final NIST standards from experimental
  Falcon/FN-DSA candidates and documents the boundary between the local
  simulation logger and the local ML-DSA-65 v2 logger; neither is production
  WORM evidence.
- **Prompt-engineering questionnaire** —
  [Regulator_Ready_Prompt_Engineering_Questionnaire.md][peq]
  (GIEN-PEQ-001, WP-142) defines audience, evidence, format and depth settings
  for reports.
- **RSI evaluation drafts** —
  [GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md][rsi-eval]
  (GIEN-RSI-EVAL-PLAN-2026-12-27, draft v0.2) defines six measurement domains,
  evaluation layers L0–L6, evidence readiness levels E0–E4, stage gates S0–S4
  with red-line halt conditions, and candidate numeric gate thresholds (§6.4)
  for a pilot. [GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md][rsi-backlog]
  (GIEN-RSI-PILOT-BACKLOG-2026-12-27, draft v0.3) drafts the pilot tasks,
  dependencies and threshold linkage, plus an illustrative worked S1 example
  and a task-to-change-log map.
  [GIEN_RSI_Pilot_Pre_Registration_Template_2026-12-27.md][rsi-prereg]
  (GIEN-RSI-PILOT-PREREG-TEMPLATE-2026-12-27, draft v0.2) is the campaign
  pre-registration template, with a fictional completed example.
  [GIEN_RSI_Gate_Threshold_Change_Log_Template_2026-12-27.md][rsi-log]
  (GIEN-RSI-THRESHOLD-LOG-TEMPLATE-2026-12-27, draft v0.3) is the append-only
  template for recording threshold changes. These are planning drafts for
  expert review, not standards, certifications, legal advice, or evidence that
  any RSI capability has been achieved.
- **GitHub repository federation** —
  [GIEN_GITHUB_REPOSITORY_FEDERATION_ARCHITECTURE.md][federation] defines six
  dedicated GIEN repositories; [gien-repository-map.yaml][repo-map] is the
  machine-readable registry;
  [scripts/bootstrap-gien-repositories.sh][bootstrap] creates the missing
  repositories as private by default after local GitHub CLI authentication.
  The six repositories are planned and are not yet created.

## Delivery convention

Work ships as numbered work packages (`WP-nnn`) through reviewable PRs
targeting `main`. Task-specific working branches identify each change; merge
order follows documented dependencies, review readiness, required checks, and
the evidence boundary. Daily dossiers are additionally exported to Drive
(docx + PDF) with a Notion closing summary.

## Compliance crosswalk

EU AI Act · NIST AI RMF 1.0 / AI 600-1 · ISO/IEC 42001 · Basel III/IV ·
SR 11-7 · SR 26-2 · DORA · NIS2 · GDPR · MAS/HKMA FEAT · FCA SMCR & Consumer
Duty · HKMA Fintech 2030 AI² · SEC Rule 17a-4 · FCRA/ECOA · ICGC/GASO ·
Interstellar AI Governance Accord · Galactic Treaty Framework (the last two,
plus CFE-1.0 and Protocol SGR-028, are fictional treaty instruments of the
simulation).

## License

MIT — see [LICENSE][license].

[license]: LICENSE
[dossier-363]: GIEN_Daily_Dossier_2026-12-29.md
[dossier-361-ext]: GIEN_Daily_Dossier_2026-12-27_EXTENDED.md
[briefing-361]: GIEN_Regulator_Briefing_Summary_2026-12-27.md
[dossier-352]: GIEN_Daily_Dossier_2026-12-18.md
[corrigendum-352]: GIEN_Daily_Dossier_2026-12-18_CORRIGENDUM.md
[dossier-352-r1]: GIEN_Daily_Dossier_2026-12-05_R1.md
[blueprint]: docs/reports/SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035.md
[monitoring-tasks]: OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md
[backbone-plan]: GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md
[backbone-ed2]: GIEN_BACKBONE_PLAN_EDITION2.md
[suite-guide]: GIEN_OMNI_SENTINEL_DOCUMENTATION_SUITE_GUIDE.md
[runbook]: OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md
[platform-plan]: OMNI_SENTINEL_PLATFORM_FEATURES_AND_IMPLEMENTATION_PLAN.md
[dossier-pack]: GIEN_DAILY_DOSSIER_TEMPLATE_PACK.md
[pqc-addendum]: GIEN_PQC_STANDARDS_ADDENDUM.md
[peq]: Regulator_Ready_Prompt_Engineering_Questionnaire.md
[rsi-eval]: GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md
[rsi-backlog]: GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md
[rsi-prereg]: GIEN_RSI_Pilot_Pre_Registration_Template_2026-12-27.md
[rsi-log]: GIEN_RSI_Gate_Threshold_Change_Log_Template_2026-12-27.md
[federation]: GIEN_GITHUB_REPOSITORY_FEDERATION_ARCHITECTURE.md
[repo-map]: gien-repository-map.yaml
[bootstrap]: scripts/bootstrap-gien-repositories.sh
