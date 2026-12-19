# Sentinel Governance Platform Roadmap

**Version:** 2.0
**Updated:** 2026-12-19
**Status:** Delivery sequence; milestones are not complete until their exit evidence is reviewed.

## Scope and baseline

This roadmap covers the GIEN/Sentinel governance reference platform and its supervisory UI. The current application is a demonstration/reference implementation: demo fixtures, UI labels, mappings, builds, and generated reports do not establish live operations, legal applicability, control effectiveness, independent assurance, or regulator acceptance. Use **DEMONSTRATION DATA** for fixtures and reserve **VERIFIED** for a named procedure run against identified inputs with retained results.

Milestones are ordered by dependency rather than promised calendar dates. Each phase can advance only when its exit criteria are evidenced against the current commit.

## Milestone 1 — Reproducible development and CI foundation

**Deliver:** a documented root-level `npm run dev` entry point to the Vercel app under `gien-platform`; pinned and reproducible installs; schema, report, crosswalk, and determinism validators; CI checks that identify the commit they tested.

**Exit evidence:** a clean dependency install, successful app build and local dev-server smoke test, passing validators, and current-head CI results. An unavailable third-party scanner is recorded as unknown/action-required, never treated as a pass.

## Milestone 2 — Versioned evidence and source contracts

**Deliver:** typed, versioned contracts for observations, controls, evidence, and assessment results. Store source identity, collection time, scope, version, provenance, freshness, limitations, and verification state. Keep deterministic fixtures separate from connected adapters.

**Exit evidence:** schema validation and regression tests cover missing, stale, partial, disputed, and failed evidence; no missing value is represented as zero or silently carried forward; fixture views are visibly labelled.

## Milestone 3 — Reviewed compliance crosswalk

**Deliver:** a versioned crosswalk from applicable source provision to control objective, test procedure, evidence artifact, result, accountable reviewer, limitation, and next review date. Separate laws, guidance, standards, contracts, and internal or fictional scenarios. Preserve the full reference inventory separately from mappings that assert coverage.

**Exit evidence:** every active mapping has authoritative source/version, scoped applicability rationale, owner, review date, and explicit evidence status. Crosswalk/schema and OSCAL drift checks pass or have an approved, traceable exception. Mapping or a passing validator is not a legal conclusion.

## Milestone 4 — Provenance-aware supervisory views

**Deliver:** risk, compliance, RAG, and alert views with source-linked timestamps, measurement windows, thresholds/versions, uncertainty, sample scope, and accessible text/table alternatives. Represent unavailable or non-comparable observations explicitly; distinguish observed data from deterministic examples.

**Exit evidence:** tests verify the status derivation and provenance path; keyboard and responsive checks cover primary workflows; no chart or status depends on color alone; unverified data cannot render as a live operational result.

## Milestone 5 — Server-side controls and auditable operations

**Deliver:** authenticated APIs and resource-specific authorization for protected reads and mutations; default-deny policy decisions; append-only audit events; explicit confirmation and independent state verification for high-impact actions. Keep browser-only simulations separate from real controls.

**Exit evidence:** authorized and unauthorized cases are tested for each protected operation; policy errors, stale bundles, missing inputs, and failed verification fail closed; no consequential control is represented as operational without an identified backend and evidence source.

## Milestone 6 — Deterministic exports and release readiness

**Deliver:** versioned CSV/JSON and dossier manifests with stable ordering, schema version, filter/window parameters, source references, known limitations, and reproducible integrity metadata. Keep draft generation distinct from approved transmission and acceptance.

**Exit evidence:** export round-trip and formula-injection tests pass; manifest inventory matches included artifacts; required build, test, security, report, crosswalk, and preview-smoke checks pass on the release commit; named owners review limitations and source mappings. A missing or unresolved required check blocks release.

## Ongoing review

Review roadmap scope and source mappings whenever regulations, standards, schemas, deployment boundaries, or connected data sources change. Record decisions and evidence in the relevant PR or review artifact. Legal applicability and independent assurance remain with accountable, qualified reviewers; they are not inferred from software output.
