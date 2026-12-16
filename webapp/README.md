# GIEN Governance Web Application

A fictional governance simulation and interface prototype. It is not a regulator-approved supervisory system, production compliance service, or source of legal advice. The visual classification banner is fictional and is not an access-control or security classification.

## Stack

React 18 + TypeScript, Vite, Tailwind CSS, React Router, Lucide React, Web Crypto (SHA-384), and jsPDF (lazy-loaded for demonstration exports). OPA/Rego examples live under `compliance/`; their presence does not mean that the browser app or any production system enforces them.

## Compliance reference data

`src/data/regimes.ts` contains 18 illustrative reference entries spanning laws, supervisory guidance, voluntary frameworks, technical/prudential standards, project-defined labels, and fictional instruments. Entries include official-source links where identified, cited provisions, source/version review dates, applicability notes, a review owner field, and a review status. `scope-review-required`, `illustrative-only`, and `simulation-only` are not compliance outcomes. No entry is represented as applicable to a particular deployment or as independently verified for legal sufficiency.

This reference inventory is distinct from `../compliance/crosswalk.yaml`, a narrower demonstration crosswalk containing only selected control hypotheses. A regime omitted from the crosswalk has no mapping asserted there; omission is not a determination that the regime is inapplicable. Its `catalog_rev` identifies the source OSCAL control-catalog revision, not the reference-inventory size or crosswalk version. Neither file establishes that a control operates, has verified evidence, or is legally sufficient.

`../docs/supervisory-control-plane/COMPLIANCE_MAPPING_MATRIX.md` and `JURISDICTIONAL_COMPLIANCE_DELTAS.md` explain scope limitations and source-specific review requirements. `../compliance/crosswalk.yaml` is a demonstration crosswalk validated against `../schemas/crosswalk.schema.json`. The ANSM Rego profile in `../compliance/ansm/` is an internal policy example, not an ANSM rule set or production enforcement point.

## Fixtures and exports

The dossier and evidence fixtures contain simulated values. Their labels, signatures, hashes, drill outcomes, and status bands are not live telemetry or independent attestations. CSV/JSON/PDF exports carry a demonstration disclaimer and are not regulatory filings or evidence that controls operated effectively.

## Setup and checks

From the repository root, run `make governance-check` to create/use `.venv`, install the pinned Python checks from `requirements-governance-checks.txt`, and run the aggregate governance validators. The docs-specific requirement file is kept in sync for CI. For the web application, run `npm install`, then `npm run dev` or `npm run build` from `webapp/`.
