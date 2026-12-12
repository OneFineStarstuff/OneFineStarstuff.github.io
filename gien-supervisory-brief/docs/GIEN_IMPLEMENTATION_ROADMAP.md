# Sentinel/GIEN v2.4 — Implementation Roadmap and Technical Design
**Scope:** large TypeScript/React/Vite console + Python telemetry + alerting + reporting · **Horizon:** 2026–2035

## 1. Repository shape

A single monorepo with enforced boundaries beats a polyrepo here, because the evidence contract is shared by every surface:

```
/apps/console        React 18 + Vite + TS (the UI)
/apps/api            Node/TS BFF (read + write paths)
/packages/schema     JSON Schema + generated TS types (single source of truth)
/packages/ui         design system, no business logic
/packages/evidence   Merkle, canonical JSON, signing (used by API and CI)
/telemetry/*.py      collectors + index computation, emit snapshot JSON
/docs/dossier        generated dossiers (never hand-edited)
```

**Dependency rule:** `console → schema → (nothing)`. The console may never import from `api` or `evidence`. Enforce with an ESLint boundary rule, not convention.

## 2. Build order (each layer typechecks before the next exists)

1. `packages/schema` — Zod or JSON Schema, then `tsc` emits types. Every index, framework, control and evidence object gets a schema **before** any component is written. This is what stops the "cell shape changed and nine pages broke" failure.
2. `telemetry/*.py` — computes indices, writes `snapshot-<window>.json` conforming to the schema. Validated in CI against `packages/schema`, so a Python field rename fails the build, not the dashboard.
3. `packages/ui` + `packages/evidence` — pure, testable, no data fetching.
4. Feature components, one index or framework at a time, each with a fixture snapshot committed.
5. Pages composed from features. App shell and routing last.

## 3. Python telemetry scripts

Four scripts, each a pure function of its inputs: `collect.py` (pull raw signals), `compute_indices.py` (weighted composites, thresholds, hysteresis), `emit_snapshot.py` (canonical JSON + SHA-256), `verify_snapshot.py` (recompute and compare).

Rules that make them regulator-defensible:
- **Determinism.** No `datetime.now()` inside a series; window boundaries passed as arguments. Seeded PRNG only.
- **Frozen inputs.** Snapshot is immutable once written; corrections produce a new snapshot with a `supersedes` field, never an edit.
- **Schema-validated output.** CI runs `jsonschema` against `packages/schema` on every emitted snapshot.
- **No business logic in the UI.** If the dashboard can compute an index, two implementations exist and they will disagree.

## 4. Alerting and notification

Threshold evaluation lives in the API, not the browser. Each rule carries: index, operator, threshold, dwell time, hysteresis band, severity, dedupe key, owner. Firing produces an audit record before it produces a notification. Channels (email, Slack, in-app) are adapters behind one interface; the audit record is the source of truth, not the message. Quiet hours and mute state are per-recipient and never suppress the audit record.

## 5. Visualisation modules

Hand-rolled SVG for anything a regulator will screenshot: gauges, sparklines, attestation heatmaps, Merkle-DAG. Deterministic rendering, no layout jitter, no chart library version drift. Recharts only for dense multi-series line charts where interaction (brush, tooltip) earns the dependency.

- **Risk heatmap** — domain × framework grid, colour by status, tooltip carries control id, evidence hash, assessed-at.
- **Correlation matrix** — symmetric, fixed ordering, values from the snapshot not recomputed client-side.
- **Governance hierarchy** — tree, keyboard navigable, depth-limited to three levels before drill-down.
- **Stakeholder log** — append-only table with virtualisation; the log is the record, the UI is a view of it.

## 6. Regulatory reporting utilities

One generator, three renderers (PDF, CSV, JSON). The JSON is canonical; PDF and CSV are projections of it. Every export embeds window, generated-at, snapshot hash, and a `FICTIONAL / SIMULATION` marker when the underlying data is simulated. Exports run as jobs, not in the request path.

## 7. Build-time and type-check reliability

- `strict: true`, plus `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes` — these two catch most real data-shape bugs.
- Path aliases per package; no `../../..` imports.
- Barrel files only at package roots, never inside feature folders (they create import cycles and slow builds).
- CI gates, in order: `tsc --noEmit` → boundary lint → schema validation of fixtures → placeholder guard (any page under 100 lines fails) → unit tests → `vite build` with a bundle budget.
- Incremental `tsbuildinfo` cached between runs; full clean build nightly.
- Generated types are never hand-edited; a CI diff check fails if `packages/schema` output is stale.

## 8. Phasing

**Phase 1 (4–6 weeks): briefing and research only.** Dossier template, index definitions with owners and thresholds, framework crosswalk, three fixtures. No UI. Exit criteria: one dossier a regulator can read without a caption, and a schema that has survived three windows without a breaking change.

**Phase 2 (8–12 weeks): MVP console.** Five pages — brief, risk indices, compliance matrix, evidence/ledger, dossier export. Simulated telemetry clearly labelled. Exit criteria: role and layer persisted in URL, every number traceable to a snapshot hash, exports reproducible byte-for-byte, and a supervisor verification harness that passes from a clean checkout.

Defer to Phase 3: live collectors, signing infrastructure, multi-tenant access, voice control, digital-twin replay.
