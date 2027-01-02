# GIEN Governance Web Application

Regulator-ready supervisory web application for the fictional GIEN planetary governance mesh and Omni-Sentinel Enterprise AI Governance Stack.

**Classification banner (every page):** TOP SECRET // SUPERVISORY EYES ONLY
**Footer (every view):** fictional-simulation disclaimer.

## Stack

React 18 + TypeScript, Vite, Tailwind CSS, React Router, Lucide React, Web Crypto (SHA-384), jsPDF (lazy-loaded for PDF exports). OPA/Rego gate hooks live under compliance/ (evaluated in CI, not in the browser).

## Phase 2 milestones

- **M1 (WP-102):** static shell + briefing viewer; dossier-2026-316 as the first sealed fixture; role-based progressive disclosure (Supervisor/Regulator, Governance Engineer, Educational); systemic-risk telemetry table with GREEN/AMBER/RED bands.
- **M2 (WP-106):** evidence drawers on every index tile validating against the WP-096 evidence-drawer JSON Schema (webapp/phase1/evidence-drawer.schema.json) + Merkle inspector (in-browser SHA-384 leaf recomputation, honest root-recomputability semantics); fixture upgraded to dossier-2026-318.
- **M3 (WP-108):** compliance matrix from the WP-096 OSCAL seed catalog (17 regimes, OSCAL/OPA status, catalog rev 1165) + Supervisory Digital Twin drills register; shared band/threshold module (src/data/bands.json + src/lib/bands.ts, consumed by telemetry/gsri_monitor.py); ANSM domain profile under compliance/ansm/.
- **M4 (WP-110):** regulator-ready exports (PDF via jsPDF / CSV / JSON, role-gated) on the compliance matrix and drills register + OPA-Rego promotion gates (compliance/promotion/promotion-gates.rego, PROMO-R1..R11) per the WP-091 evidence contract.
- **CI trust + knowledge backbone (WP-114):** determinism lint (no Math.random) with crypto helpers, Playwright watermark and bands-bound p(doom) invariants, reproducible build gate, accessible Sparkline, checksum-pinned OPA bundle script (fail-closed), OSCAL diff focus, GLOSSARY.md, CONSTITUTION.md, compliance crosswalk + schema + validator; see docs/ci-trust-backbone.md.
- **WP-117 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-324 lineage; evidence payloads now embed the weekly G-SRI/S_sys series (GIEN-DOSSIER-2026-319 -> -324 closes); the dossier-324 domain board is rendered; honesty model unchanged.
- **WP-121 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-330 lineage; evidence payloads now embed the inline G-SRI/S_sys/p(doom) daily-close series (GIEN-DOSSIER-2026-326 -> -330); honesty model unchanged, dossier-2026-324 retained as archive.
- **WP-134 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-336 lineage; evidence payloads now embed the inline G-SRI/S_sys/p(doom) daily-close series (GIEN-DOSSIER-2026-332 -> -336); honesty model unchanged, dossier-2026-330 retained as archive.
- **WP-161 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-342 lineage; evidence payloads now embed the inline G-SRI/S_sys/p(doom) daily-close series (GIEN-DOSSIER-2026-338 -> -342, with the dossier-339 point labeled as the flagged pre-window-close provisional filing per runbook A-06); honesty model unchanged, dossier-2026-336 retained as archive.
- **WP-172 (delivered):** briefing, evidence, and Dashboard fixtures upgraded to the sealed dossier-2026-346 weekly-aggregation lineage; the inline series now runs GIEN-DOSSIER-2026-338 -> -346, with closes 340 through 346 taken from the sealed weekly aggregation; honesty model unchanged, dossier-2026-342 retained as archive.
- **WP-176 (delivered):** export watermark coverage and provenance refresh in src/lib/export.ts: the sealed-corpus ID and frozen Merkle root now derive from the dossier-2026-346 fixture (replacing the stale dossier-2026-320 constants), CSV exports carry the full metadata block plus the fictional-simulation disclaimer, and every PDF page carries a diagonal SIMULATED DATA - NOT EVIDENCE watermark.
- **WP-179 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-348 Monday college-resumption lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -348, adding the sealed 347 light-cycle and 348 Monday closes. Export stems are gien-compliance-2026-348 and gien-drills-2026-348. Honesty model unchanged; dossier-2026-346 retained as archive.
- **WP-188 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-351 Thursday normal-edition lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -351, adding the sealed 349, 350, and 351 closes. Export stems are gien-compliance-2026-351 and gien-drills-2026-351. Honesty model unchanged; dossier-2026-348 retained as archive.
- **WP-199 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-355 Monday college-resumption lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -355, adding the sealed 352 through 355 closes. Export stems are gien-compliance-2026-355 and gien-drills-2026-355. Honesty model unchanged; dossier-2026-351 retained as archive.
- **WP-201 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-356 Tuesday normal-edition lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -356. Export stems are gien-compliance-2026-356 and gien-drills-2026-356. Honesty model unchanged; dossier-2026-355 retained as archive.
- **WP-203 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-358 Thursday normal-edition lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -358, including the sealed Wednesday close 357. Export stems are gien-compliance-2026-358 and gien-drills-2026-358. Honesty model unchanged; dossier-2026-356 retained as archive.
- **WP-204 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-359 Friday normal-edition lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -359. Export stems are gien-compliance-2026-359 and gien-drills-2026-359. Omega-GAR was not restated in the sealed Friday dossier and is not carried forward. The dossier-358 evidence archive corrects a swapped A-SRI / CGR-I pair. Honesty model otherwise unchanged; dossier-2026-358 retained as archive.
- **WP-209 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-361 Sunday light-cycle lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -361. The sealed Saturday weekly aggregation repeats the Friday index values and says Friday was unobserved; both sealed points are kept. Export stems are gien-compliance-2026-361 and gien-drills-2026-361. Honesty model unchanged; dossier-2026-359 retained as archive.
- **WP-212 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-362 Monday normal-edition lineage. The inline series now runs GIEN-DOSSIER-2026-338 -> -362. Export stems are gien-compliance-2026-362 and gien-drills-2026-362. Honesty model unchanged; dossier-2026-361 retained as archive.
- **WP-218/365 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed dossier-2026-365 Thursday normal-edition fixture. Export stems are gien-compliance-2026-365 and gien-drills-2026-365. Honesty model unchanged; dossier-2026-364 remains available for historical comparison.
- **WP-222 (delivered):** briefing, evidence, Dashboard, and export provenance upgraded to the sealed GIEN-DOSSIER-2027-001 Friday normal-edition fixture. The inline series appends the sealed Thursday close and this Friday close. Honesty model unchanged; dossier-2026-365 retained as archive.
- **WP-116:** ANSM profile promoted advisory -> enforced in the compliance matrix (PROMO-R11 college adjudication, 2026-11-19, 5/5, zero denies); Dashboard fixture upgraded to dossier-2026-321 (dossier-2026-318 retained as archive); drills register updated (R-2026-321 executed/CONTAINED; DRILL-055 Cobalt-Trellis planned, freeze vote 2026-11-21, live week of 2026-11-23).

## Run

    npm install
    npm run dev      # Vite dev server
    npm run build    # production build (SSG-friendly static output)

## Exports (M4)

The compliance matrix and drills register pages carry an Export menu (PDF / CSV / JSON). Every export is a rendering of the sealed dossier corpus, carries the sealed Merkle root and the fictional-simulation disclaimer, and is not itself evidence. Supervisor exports contain bands and outcomes only; engineer and educational exports add the full notes, mirroring the on-screen role gating. CSV fields with formula-injection prefixes (=, +, -, @, tab) are guarded. PDF pages carry a light diagonal per-page SIMULATED DATA - NOT EVIDENCE watermark (WP-176).

## Promotion gates (M4)

compliance/promotion/promotion-gates.rego (package gien.promotion) is a deny-by-default OPA policy evaluated against a change descriptor: work-package declaration, sealed-corpus + frozen-Merkle-root linkage, WP-096 evidence digests, band invariants, the honesty model (root_recomputable must remain false), and a college-adjudication requirement for advisory-to-enforced profile promotions. The ANSM profile cleared that gate on 2026-11-19 (PROMO-R11, 5/5) and is now enforced. See compliance/promotion/README.md for the input contract and opa eval usage.

## Data source of truth

All rendered values derive from the latest sealed dossier lineage. Dashboard headline cards and provenance are **generated at build time** from the sealed `GIEN_Daily_Dossier_YYYY-MM-DD.md` files at the repository root — see below. Hand-written fixtures in `src/data/` are retained as archives for the briefing, evidence, and compliance views.

## Generated dossier data (build-time pipeline)

`src/data/generated/` (`latest.ts`, `manifest.ts`, `latest.json`) is produced by `scripts/generate-data.mjs` from the sealed dossier Markdown corpus and **committed to the repository** so any tool (tsc, Vite, Playwright, Netlify) can consume it without running codegen:

    npm run generate:data         # regenerate src/data/generated/ after dossier changes
    npm run generate:data:check   # fail if committed generated files are stale
    npm test                      # parser unit tests + freshness + integration checks

- The parser extracts the dossier ID, evaluation window, frozen Merkle root, PQC signature blocks, dashboard-checklist headlines (G-SRI / TEE / zkML), continuity status, and alert level.
- **Strict sealed-anchor gate:** the *latest* dossier must yield all required fields or generation exits non-zero — a format regression can never silently render stale or missing data.
- **Freshness gate:** `npm run build` runs `generate:data:check` first, so a new dossier committed without regenerating fails the build. Older dossiers are listed in `manifest.ts` with warnings instead of failures (historical formats vary).
- `latest.json` mirrors the latest dossier as plain JSON for tests and tooling (e.g. `tests/e2e/watermark.spec.ts` derives its provenance assertions from it).
- Netlify builds `webapp/` from the repository root (`netlify.toml`), so the deployed site is the same app CI builds and tests.

## Shared band thresholds

webapp/src/data/bands.json is the single machine-readable threshold source. The webapp consumes it through src/lib/bands.ts (typed computeBand); the Python telemetry monitor (telemetry/gsri_monitor.py) consumes the same file, so the webapp, the monitors, and the dossier template share one definition.

## Evidence honesty model

Evidence payloads validate against the WP-096 schema in-app. The per-artefact WORM leaf digests are not part of the static daily corpus, so every payload declares root_recomputable: false and the Merkle inspector reports a root MISMATCH as the expected static-demo outcome rather than claiming verification it cannot perform. The promotion gate (PROMO-R9) enforces the same honesty invariant in CI.

*Fictional-simulation disclaimer: GIEN, Omni-Sentinel, CFE-1.0, Protocol SGR-028 and all indices, drills, filings, signatures, and Merkle roots shown are simulated artefacts and do not describe real systems.*
