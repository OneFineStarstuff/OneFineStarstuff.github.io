# GIEN Governance Web Application

A fictional governance simulation and interface prototype. It is not a regulator-approved supervisory system, production compliance service, or source of legal advice. The visual classification banner is fictional and is not an access-control or security classification.

## Stack

React 18 + TypeScript, Vite, Tailwind CSS, React Router, Lucide React, Web Crypto (SHA-384), and jsPDF (lazy-loaded for demonstration exports). OPA/Rego examples live under `compliance/`; their presence does not mean that the browser app or any production system enforces them.

## Compliance reference data

`src/data/regimes.ts` contains 18 illustrative reference entries spanning laws, supervisory guidance, voluntary frameworks, technical/prudential standards, project-defined labels, and fictional instruments. Entries include official-source links where identified, cited provisions, source/version review dates, applicability notes, a review owner field, and a review status. `scope-review-required`, `illustrative-only`, and `simulation-only` are not compliance outcomes. No entry is represented as applicable to a particular deployment or as independently verified for legal sufficiency.

## Historical implementation milestones

The following entries describe the evolution of this demonstration application; they are not claims of production enforcement, verified controls, or regulatory acceptance.

- **M1 (WP-102):** static shell + briefing viewer; dossier-2026-316 as the first sealed fixture; role-based progressive disclosure (Supervisor/Regulator, Governance Engineer, Educational); systemic-risk telemetry table with GREEN/AMBER/RED bands.
- **M2 (WP-106):** evidence drawers on every index tile validating against the WP-096 evidence-drawer JSON Schema (webapp/phase1/evidence-drawer.schema.json) + Merkle inspector (in-browser SHA-384 leaf recomputation, honest root-recomputability semantics); fixture upgraded to dossier-2026-318.
- **M3 (WP-108):** compliance matrix from the WP-096 OSCAL seed catalog (17 regimes, OSCAL/OPA status, catalog rev 1165) + Supervisory Digital Twin drills register; shared band/threshold module (src/data/bands.json + src/lib/bands.ts, consumed by telemetry/gsri_monitor.py); ANSM domain profile under compliance/ansm/.
- **M4 (WP-110):** demonstration exports (PDF via jsPDF / CSV / JSON, role-gated) on the compliance matrix and drills register + OPA-Rego examples (compliance/promotion/promotion-gates.rego, PROMO-R1..R11) per the WP-091 evidence contract.
- **CI trust + knowledge backbone (WP-114):** determinism lint (no Math.random) with crypto helpers, Playwright watermark and bands-bound p(doom) invariants, reproducible build gate, accessible Sparkline, checksum-pinned OPA bundle script (fail-closed), OSCAL diff focus, GLOSSARY.md, CONSTITUTION.md, compliance crosswalk + schema + validator; see docs/ci-trust-backbone.md.
- **WP-117 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-324 lineage; evidence payloads now embed the weekly G-SRI/S_sys series (GIEN-DOSSIER-2026-319 -> -324 closes); the dossier-324 domain board is rendered; honesty model unchanged.
- **WP-121 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-330 lineage; evidence payloads now embed the inline G-SRI/S_sys/p(doom) daily-close series (GIEN-DOSSIER-2026-326 -> -330); honesty model unchanged, dossier-2026-324 retained as archive.
- **WP-134 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-336 lineage; evidence payloads now embed the inline G-SRI/S_sys/p(doom) daily-close series (GIEN-DOSSIER-2026-332 -> -336); honesty model unchanged, dossier-2026-330 retained as archive.
- **WP-161 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-342 lineage; evidence payloads now embed the inline G-SRI/S_sys/p(doom) daily-close series (GIEN-DOSSIER-2026-338 -> -342, with the dossier-339 point labeled as the flagged pre-window-close provisional filing per runbook A-06); honesty model unchanged, dossier-2026-336 retained as archive.
- **WP-172 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-346 weekly-aggregation lineage; the inline series runs GIEN-DOSSIER-2026-338 -> -346, with closes 340 through 346 taken from the sealed weekly aggregation; honesty model unchanged, dossier-2026-342 retained as archive.
- **WP-176 (delivered):** export watermark coverage and provenance refresh in src/lib/export.ts: the sealed-corpus ID and frozen Merkle root derive from the dossier fixture; CSV exports carry the full metadata block plus the fictional-simulation disclaimer, and every PDF page carries a diagonal SIMULATED DATA - NOT EVIDENCE watermark.
- **WP-179 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-348 lineage; previous fixture retained as archive.
- **WP-188 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-351 lineage; export stems are gien-compliance-2026-351 and gien-drills-2026-351; dossier-2026-348 retained as archive.
- **WP-199 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-355 lineage; export stems are gien-compliance-2026-355 and gien-drills-2026-355; dossier-2026-351 retained as archive.
- **WP-116 (historical fixture assertion):** an older branch records an ANSM profile promotion based on a simulated college adjudication. This is not ANSM approval, production enforcement, or a compliance determination; current reference data marks ANSM as demonstration-only and requires source/applicability review.

This reference inventory is distinct from `../compliance/crosswalk.yaml`, a narrower demonstration crosswalk containing only selected control hypotheses. A regime omitted from the crosswalk has no mapping asserted there; omission is not a determination that the regime is inapplicable. Its `catalog_rev` identifies the source OSCAL control-catalog revision, not the reference-inventory size or crosswalk version. Neither file establishes that a control operates, has verified evidence, or is legally sufficient.

`../docs/supervisory-control-plane/COMPLIANCE_MAPPING_MATRIX.md` and `JURISDICTIONAL_COMPLIANCE_DELTAS.md` explain scope limitations and source-specific review requirements. `../compliance/crosswalk.yaml` is a demonstration crosswalk validated against `../schemas/crosswalk.schema.json`. The ANSM Rego profile in `../compliance/ansm/` is an internal policy example, not an ANSM rule set or production enforcement point.

## Fixtures and exports

The dossier and evidence fixtures contain simulated values. Their labels, signatures, hashes, drill outcomes, and status bands are not live telemetry or independent attestations. CSV/JSON/PDF exports carry a demonstration disclaimer and are not regulatory filings or evidence that controls operated effectively.

## Setup and checks

From the repository root, run `make governance-check` to create/use `.venv`, install the pinned Python checks from `requirements-governance-checks.txt`, and run the aggregate governance validators. The docs-specific requirement file is kept in sync for CI. For the web application, run `npm install`, then `npm run dev` or `npm run build` from `webapp/`.

## Historical policy and data lineage

`compliance/promotion/promotion-gates.rego` is a demonstration policy example; its presence or a successful fixture evaluation does not establish production enforcement or legal sufficiency. Historical dossier fixture changes are retained in the changelog. The current rendered data lineage is dossier-2026-355, with older dossier fixtures retained as archives. The compliance matrix and drills register remain demonstration data, and the ANSM profile is not represented as approved or enforced by ANSM.

## Shared band thresholds

`webapp/src/data/bands.json` is the single machine-readable threshold source. The webapp consumes it through `src/lib/bands.ts` (typed `computeBand`); the Python telemetry monitor (`telemetry/gsri_monitor.py`) consumes the same file, so the webapp, monitors, and dossier template share one definition.

## Evidence honesty model

Evidence payloads validate against the WP-096 schema in-app. The per-artifact WORM leaf digests are not part of the static daily corpus, so every payload declares `root_recomputable: false` and the Merkle inspector reports the expected static-demo outcome rather than claiming verification it cannot perform. This fixture state is not a cryptographic assurance result.

*Fictional-simulation disclaimer: GIEN, Omni-Sentinel, CFE-1.0, Protocol SGR-028 and all indices, drills, filings, signatures, and Merkle roots shown are simulated artifacts and do not describe real systems.*
