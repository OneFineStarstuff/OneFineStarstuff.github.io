# Regulator-Ready Prompt Engineering Configuration Questionnaire

| Field | Value |
| --- | --- |
| Document ID | GIEN-PEQ-001 |
| Work package | WP-142 |
| Edition | 1.1, 2026-12-05 |
| Status | NORMATIVE CONFIGURATION INSTRUMENT, CLASS_1, PUBLIC-SIM |
| Suite guide | OMNI-DOC-SUITE-001 (WP-141); its section 6 carries the compact question form, this instrument is the full edition |
| Owner | GIEN Supervisory Automation Cell (fictional) |
| Operators | Governance, risk and platform engineering staff configuring an AI assistant |
| Configures | Generation of the GIEN / Omni-Sentinel governance-stack artifact family |

> Fictional simulation notice. GIEN, Omni-Sentinel and Sentinel v2.4 are a
governance simulation. Every index, threshold, drill, signature block and
identifier in this questionnaire that belongs to the simulation is fictional
simulated data with placeholder values. The regulatory instruments cited by
identifier are real; citing them indicates study material only and never
endorsement, alignment or compliance of any real or fictional system.

## 1. Purpose, scope and usage

### 1.1 What this questionnaire configures

An operator answers six questions (four primary, two supplementary). The
answers compile into one machine-readable configuration block embedded in the
system prompt of the AI assistant that generates the artifact family below.

| # | Generated artifact family | Repository exemplar |
| --- | --- | --- |
| F1 | AI-safety and systemic-risk supervision platform runbook | `OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md` (WP-137) |
| F2 | 2026-2035 roadmap and architecture report | `GIEN_Regulator_Defensible_CICD_Pipeline_Design_2026-11-02.md` and webapp design editions |
| F3 | React 18 / TypeScript / Vite governance dashboard reference implementation | `webapp/` and `gien-platform/` |
| F4 | Daily DevSecOps / AI-governance supervision dossier (24 h window closing 09:00 UTC) | `GIEN_Daily_Dossier_YYYY-MM-DD.md` series |

### 1.2 The three evaluation axes

Every option in this questionnaire is scored against the same three axes.

| Axis | Question it answers | What a high score looks like |
| --- | --- | --- |
| Compliance clarity | Can a regulator tell real obligations from simulation, and trace every claim to a control? | Real instruments cited by official identifier; fiction visibly tagged; one traceability table per deliverable |
| Developer usability | Can engineering consume the output directly? | Code that runs with the documented commands; conventions, types and tests present; no prose-only pseudocode |
| Auditability | Does the output support evidence preservation and review? | Versioned artifacts, digests, chain-linked seals, reproducible builds, reviewable change history |

### 1.3 The non-negotiable invariant

Fictional governance-simulation elements must always remain distinguishable
from real-world regulatory frameworks. Every option in this questionnaire
preserves the invariant; Question 2 selects only *how* the distinction is
carried. No answer may remove the distinction.

### 1.4 How to answer

- Answer with a single option letter per question; defaults are marked.
- Six answers take about 15 minutes and fully determine the generation profile.
- If outputs must diverge per audience, answer once per audience and embed the
  nearest-match block in each assistant session.
- Unanswered questions fall back to the recommended default, and the assistant
  must state which defaults were applied in the deliverable's abstract.

### 1.5 Output contract (applies regardless of answers)

- Deliverable text is wrapped in `<title>`, `<abstract>` and `<content>` tags.
- Dossiers state the 24 h supervision window as D-1 09:00 UTC to D 09:00 UTC.
- Every simulated metric carries a `[SIMULATED]` marker at first use per
  section, and the abstract carries one simulation notice.
- Real frameworks are cited by official identifier, for example Regulation
  (EU) 2024/1689 (EU AI Act) and Regulation (EU) 2022/2554 (DORA).
- Each deliverable contains a control-to-requirement traceability table.
- Output language is English unless the operator states otherwise.

## 2. Audience architecture (fixed frame)

The generated package always carries three layers. The questionnaire tunes
each layer; no answer removes a layer.

| Audience | Primary layer consumed | What that audience needs |
| --- | --- | --- |
| Supervisors and examiners of regulated financial institutions | Executive summary plus regulatory evidence layer | Accountability posture, model-risk governance, operational resilience, record retention, control-to-requirement traceability |
| Board and C-suite | Executive summary | Decision-ready posture, trend, exceptions, one decision block |
| Engineering and DevSecOps | Engineering appendix | Runnable code, wiring, alert ladders, remediation runbooks, acceptance commands |

Layer order in every deliverable: executive summary, then regulatory
evidence, then engineering appendix. The evidence layer cites only the real
instruments listed in the compliance crosswalk and the fictional elements
marked per Question 2.

## 3. Question 1 — Report consolidation scope

Prompt: should the assistant deliver F1-F4 as one consolidated technical
report, a modular suite, or a consolidated core with machine-readable annexes?

| Option | Meaning |
| --- | --- |
| A | Single consolidated technical report: runbook, 2026-2035 roadmap and architecture, dashboard code and dossier template as internal sections of one document |
| B | Modular suite: one standalone document per family (F1-F4), each with its own metadata block and traceability table |
| C | Consolidated core plus annexes: one narrative report for F1 and F2, with F3 and F4 delivered as executable and template annexes referenced by stable IDs |

What changes in the generated output:

- A — one long document; code appears as fenced blocks inside sections; one
  traceability table covers everything.
- B — four documents; each carries its own metadata block, simulation notice
  and traceability table; cross-references by document ID.
- C — one report body plus annex files; the body seals each annex by digest
  and stable ID; annexes remain independently consumable.

| Axis | A: consolidated | B: modular | C: core plus annexes |
| --- | --- | --- | --- |
| Compliance clarity | High: one canonical narrative, one traceability table, no cross-document drift | Medium: consistent framing must be maintained across four documents; drift risk between them | High: canonical narrative for the regulatory story, self-describing annexes |
| Developer usability | Low-to-medium: code interleaved with prose is awkward to extract and run | High: each artifact directly runnable or fillable | High: annexes are whole files; acceptance commands run against them |
| Auditability | High: single artifact to version, digest and seal | Medium: multiple seals and manifests; the reviewer must assemble the picture | High: the report is the index; annex digests make tampering evident |

Recommendation: **C** (default). It gives the regulator one readable document
while keeping code and templates executable, and the body-plus-digest pattern
is the cheapest to audit. Choose A for a fixed-page filing that must be read
linearly; choose B only when different teams own different components.

## 4. Question 2 — Fictional/real separation mode

Prompt: how should fictional GIEN/Omni-Sentinel material be separated from the
real regulatory frameworks cited alongside it? The invariant in 1.3 holds for
every option.

| Option | Meaning |
| --- | --- |
| A | Strict separation: the body cites only real instruments; all simulation content lives in one dedicated appendix, for example Appendix F |
| B | Inline integration: fictional elements appear where the narrative needs them, each tagged `[FICTIONAL]` at first use, plus one global fiction-to-real mapping table |
| C | Light annotation: one global simulation notice; individual elements are not marked |

What changes in the generated output:

- A — the regulatory body reads like a compliance brief; the simulation is
  quarantined in the appendix with its own notice and mapping table.
- B — the narrative flows where the simulation is the subject; every first
  use of a fictional index, drill or signature block is tagged inline; one
  mapping table lists each fictional construct and the nearest real analogue.
- C — the notice is carried only at the top; nothing else is marked.

| Axis | A: strict appendix | B: inline tagged | C: light |
| --- | --- | --- | --- |
| Compliance clarity | Highest: the body is quotable without caveats; zero ambiguity about what is real | High while tag discipline holds; tags are greppable, so discipline is testable | Low: a reader can mistake fiction for regulatory fact; prohibited for regulator-facing output |
| Developer usability | Medium: readers must cross-reference the appendix to see how the platform narrative maps to obligations | High: narrative and obligations sit side by side with the mapping table as the lookup | Highest for uninterrupted reading, at clarity's expense |
| Auditability | High: separation simplifies evidence review | High: tags and the mapping table form a machine-checkable index; a lint rule can fail untagged fiction | Low: no per-element provenance to review |

Recommendation: **B** for this corpus (the dossier tradition already works
this way, and the tags are lintable). Switch to A when the document will be
quoted in a context that must contain no simulation content at all. C is
permitted only for internal engineering drafts, never for regulator-facing
deliverables.

## 5. Question 3 — Technical depth level

Prompt: at what depth should the assistant generate the two technical tracks?
Answer separately for each track.

- Track T1 — dashboard stack: React 18, TypeScript, Vite, Tailwind CSS,
  React Router, Lucide.
- Track T2 — post-quantum cryptography: FIPS 203 (ML-KEM), FIPS 204
  (ML-DSA), FIPS 205 (SLH-DSA), published August 2024, and hybrid migration.

| Level | Meaning |
| --- | --- |
| L1 | Conceptual: architecture diagrams, component trees, data flow, parameter-set tables; no compiling code |
| L2 | Runnable example: a minimal compiling application or reference key ceremony that passes the documented acceptance commands |
| L3 | Production-ready: hardened types, tests, CI wiring, e2e invariants, reproducible-build digests; for PQC, hybrid classical-plus-PQC bridges and a crypto-agility inventory |

Acceptance commands that L2 code must pass (dashboard track):

```bash
npm install
npm run dev
npm run build
```

PQC track constraints at every level:

- FIPS 203, FIPS 204 and FIPS 205 are real standards; the GIEN deployment of
  them is fictional and every code or ceremony sample is `[SIMULATED]`.
- Never label generated PQC code "FIPS-validated" or "FIPS-compliant";
  validation applies only to certified modules, which the simulation does not
  include.
- Migration guidance should describe hybrid operation (classical plus PQC)
  during transition and crypto-agility as the controlling design principle.

| Axis | L1: conceptual | L2: runnable | L3: production-ready |
| --- | --- | --- | --- |
| Compliance clarity (T1) | Highest for non-technical readers; nothing to misread | High: bounded, labeled example; the acceptance commands demonstrate the claim | Medium: depth can bury the regulatory narrative; relies on the summary layer |
| Compliance clarity (T2) | High: standards landscape and timeline without code | High: parameter sets and ceremonies made concrete with explicit educational caveats | Medium-high: strong detail but heavier to review |
| Developer usability | Low: nothing to run | High: runs locally with three commands; the artifact is the example | Highest: tests, types and CI wiring make it adoptable as a baseline |
| Auditability | Low-to-medium: assertions without executable evidence | Medium: reproducible example builds can be digested | Highest: test results, e2e invariants and reproducible-build digests are direct audit evidence |

Recommendation: **L2 for regulator-facing exemplars** in both tracks, and
**L3 for the engineering appendix** when the output will seed the repository.
L1 is appropriate when the deliverable is a briefing, not a build.

## 6. Question 4 — Dossier format choice

Prompt: should the assistant deliver dossier F4 as a template, a fully
populated simulated dossier, or both?

| Option | Meaning |
| --- | --- |
| A | Markdown and JSON templates only: section structure, field schema and placeholder slots |
| B | Fully populated simulated dossier for the 24 h window closing 09:00 UTC, every value marked `[SIMULATED]` |
| C | Both: the template defines the contract; one populated exemplar demonstrates the sealed, chain-linked evidence pattern |

What changes in the generated output:

- A — schemas and empty slots; suitable as an intake contract for real data.
- B — a complete edition with indices, seals, signature blocks and readiness
  certificate, all simulated.
- C — template plus one exemplar per retention cycle; the exemplar is
  chain-linked to the previous dossier root.

| Axis | A: template | B: populated | C: both |
| --- | --- | --- | --- |
| Compliance clarity | High: the structure is visible without data noise | Medium-high: every value must be visibly simulated to avoid misreading | High: contract and demonstrated practice in one package |
| Developer usability | High for teams adopting the format; low for demonstration | Medium: demonstrates, but must never be mistaken for a live record | High: adopters get the schema and a worked reference |
| Auditability | Medium: structure reviewable, no content to digest | High: hash-chain over populated content, seals and daily manifest | Highest: the template fixes the invariants; the exemplar proves them on data |

Recommendation: **C**. The template is the durable contract; the populated
exemplar is what a reviewer actually inspects.

## 7. Question 5 — Executive summary depth (supplementary)

Prompt: how dense should the executive summary layer be?

| Option | Meaning |
| --- | --- |
| A | High-level posture: one page, trend arrows, alert level, three bullets |
| B | Decision-oriented: posture plus an explicit decision block (approve, investigate, hold) with options and deadlines |
| C | Metric-dense: summary tables carrying the headline indices and window-over-window deltas |
| D | Combined: one-page posture, then a decision block, then a compact metric table |

| Axis | A | B | C | D |
| --- | --- | --- | --- | --- |
| Compliance clarity | High but thin | High: decisions map to accountable owners | Medium: numbers without narrative can mislead | High |
| Developer usability | Low (by design) | Medium: decisions imply work items | Medium: metrics seed dashboards | Medium |
| Auditability | Low: little to verify | High: decisions are timestamped evidence | Medium-high: tables are diffable | Highest |

Recommendation: **D** for regulator- and board-facing deliverables; A is
acceptable for internal standups.

## 8. Question 6 — Output format and retention (supplementary)

Prompt: in what formats should dossiers be emitted and preserved?

| Option | Meaning |
| --- | --- |
| A | Human-readable: PDF or Word summary per dossier |
| B | Machine-readable: versioned JSON plus Markdown records of record |
| C | Dashboard: the dossier renders through the governance web application |
| D | Hybrid: machine-readable records of record, human-readable summary export, dashboard rendering |

Retention controls that option D carries (mapped to the fictional WORM
Object Lock pattern with ten-year retention):

- Structured, versioned, machine-readable records as the records of record.
- A daily manifest with content digests, chain-linked to the previous day.
- Immutable storage (write-once, object-lock) for the record set.
- A human-readable PDF summary generated from, and digested against, the
  record set.

| Axis | A: PDF/Word | B: JSON/MD | C: dashboard | D: hybrid |
| --- | --- | --- | --- | --- |
| Compliance clarity | High for readers; low for machines | High: schemas make obligations checkable | Medium: depends on the app staying available | High at both layers |
| Developer usability | Low | High: pipeline-friendly | High for exploration | High |
| Auditability | Medium: hard to diff and verify at scale | High: digests and chains | Low-to-medium: a rendering, not a record | Highest: record of record plus sealed human summary |

Recommendation: **D**. Human summaries persuade; machine records survive.

## 9. Answer sheet and machine-readable configuration block

Answer sheet template:

```text
Q1 consolidation scope     : [A | B | C]
Q2 separation mode         : [A | B | C]
Q3 depth, dashboard (T1)   : [L1 | L2 | L3]
Q3 depth, PQC (T2)         : [L1 | L2 | L3]
Q4 dossier format          : [A | B | C]
Q5 executive summary depth : [A | B | C | D]
Q6 output format/retention : [A | B | C | D]
```

Compiled configuration block (recommended profile shown; embed verbatim):

```json
{
  "questionnaire_id": "GIEN-PEQ-001",
  "edition": "1.1",
  "answered": "2026-12-05",
  "defaults_applied": [],
  "answers": {
    "q1_consolidation_scope": "C",
    "q2_separation_mode": "B",
    "q3_depth_dashboard": "L2",
    "q3_depth_pqc": "L2",
    "q4_dossier_format": "C",
    "q5_exec_summary_depth": "D",
    "q6_output_retention": "D"
  },
  "invariants": {
    "fictional_real_distinguishable": true,
    "output_tags": ["title", "abstract", "content"],
    "dossier_window_utc": "D-1T09:00Z/DT09:00Z",
    "simulated_metric_marker": "[SIMULATED]"
  }
}
```

## 10. Compiled system prompt skeleton

The operator pastes this skeleton with the configuration block embedded.

```text
You generate regulator-ready DevSecOps, AI-governance and systemic-risk
supervision artifacts for the GIEN / Omni-Sentinel governance simulation.

Audience layering: executive summary, then regulatory evidence, then
engineering appendix; all three layers in every deliverable.

<CONFIGURATION BLOCK - paste the compiled JSON from section 9>

Standing rules:
1. Wrap deliverable text in <title>, <abstract> and <content> tags.
2. Dossier windows run D-1 09:00 UTC to D 09:00 UTC.
3. Mark every simulated metric [SIMULATED] at first use per section.
4. Cite real instruments by official identifier, e.g. Regulation (EU)
   2024/1689, Regulation (EU) 2022/2554, NIST AI RMF 1.0 / AI 600-1,
   ISO/IEC 42001:2023, FIPS 203/204/205.
5. Keep fictional constructs distinguishable from real regulations per
   the separation mode; never imply endorsement or compliance.
6. Include a control-to-requirement traceability table.
7. Technical depth per the configuration block; L2+ code must pass the
   documented acceptance commands; never label PQC code FIPS-validated.
8. State any defaults applied in the abstract.
```

## 11. Indicative fiction-to-real mapping

Indicative study mapping only. No authority endorses this corpus, and nothing
here claims compliance of any real or fictional system.

| Fictional construct | Nearest real-world analogue (indicative) |
| --- | --- |
| GIEN planetary governance mesh | Supranational supervisory coordination bodies (study analogue) |
| Omni-Sentinel / Sentinel v2.4 stack | Model risk management and monitoring programs (SR 11-7 tradition; ISO/IEC 42001 monitoring controls) |
| G-SRI, C-SRI and systemic indices | Macroprudential monitoring indicator sets |
| Daily dossier, 24 h window to 09:00 UTC | Supervisory reporting and resilience-testing cycles (DORA tradition) |
| GREEN / EL-1 / ELEVATED / RED alert ladder | Escalation ladders in operational-resilience incident frameworks |
| WORM Object Lock, ten-year retention | Books-and-records preservation expectations (SEC Rule 17a-4 tradition) |
| Three-signature PQC block (ML-DSA-87 / Falcon-1024 / SLH-DSA) | FIPS 203/204/205 migration planning; hybrid key ceremonies |
| TLA+ constitution invariants | Formal methods in safety-critical control systems |

## 12. Compliance impact summary matrix

| Dimension | Compliance clarity | Developer usability | Auditability | Default |
| --- | --- | --- | --- | --- |
| Q1 scope | A high, B medium, C high | A low-med, B high, C high | A high, B medium, C high | C |
| Q2 separation | A highest, B high, C low | A medium, B high, C highest | A high, B high, C low | B |
| Q3 depth | L1 high, L2 high, L3 medium | L1 low, L2 high, L3 highest | L1 low-med, L2 medium, L3 highest | L2 (L3 annex) |
| Q4 dossier | A high, B med-high, C high | A high, B medium, C high | A medium, B high, C highest | C |
| Q5 summary | D highest | B/C medium | D highest | D |
| Q6 retention | D high | B/D high | D highest | D |

## 13. Acceptance checklist for generated artifacts

- [ ] All six questions answered or defaults recorded in the abstract.
- [ ] Deliverable wrapped in `<title>`, `<abstract>`, `<content>` tags.
- [ ] Dossier window stamped D-1 09:00 UTC to D 09:00 UTC.
- [ ] Every simulated metric carries `[SIMULATED]` per the separation mode.
- [ ] Real instruments cited by official identifier and unchanged in meaning.
- [ ] Fictional-to-real mapping table present and marked indicative.
- [ ] Control-to-requirement traceability table present.
- [ ] L2+ code passes the three acceptance commands.
- [ ] No generated text claims FIPS validation, endorsement or compliance.
- [ ] Retention block matches the Question 6 answer.

## 14. Change record

| Edition | Date | Work package | Change |
| --- | --- | --- | --- |
| 1.0 | 2026-12-04 | WP-138 | Initial instrument: four primary dimensions, two supplementary dimensions, per-option impact analysis on the three axes, compiled configuration block and system prompt skeleton |
| 1.1 | 2026-12-05 | WP-142 | Re-issued on main as the detailed operator instrument behind OMNI-DOC-SUITE-001 section 6; work-package numbering realigned (the WP-138 name is claimed by PR #315) |
