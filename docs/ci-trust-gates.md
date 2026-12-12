# CI trust gates (WP-119, wave P0 of the EU AI Act / DORA compliance plan)

Wakes the dormant WP-114 backbone scripts into enforceable CI gates. The plan of record is the
2026-11-21 compliance-mapping report (canvas: ci-trust-compliance-plan).

## Gate table

| Gate | Method | Maps to (EU AI Act) | Maps to (DORA) | Owner | Exit criteria |
| --- | --- | --- | --- | --- | --- |
| determinism | scripts/determinism_scan.sh + lint/eslint.gien.cjs (A1) | Art. 15 (robustness) | Art. 6 + CDR (EU) 2024/1774 change management | governance-engineers | no executable Math.random usage; comment-only references are excluded |
| crosswalk | scripts/validate_crosswalk.mjs (B7) | Art. 9/17 evidence | Art. 6 framework documentation | governance-engineers | CROSSWALK VALID using Ajv Draft 2020-12; yaml+ajv majors installed in job |
| oscal-diff | scripts/crosswalk_snapshot.mjs + scripts/oscal_diff.mjs (A7) | Annex IV documentation currency | Art. 6(4)-(5) monitoring | governance-engineers | main and PR crosswalks are converted to snapshots; exit 0 on no drift, exit 2 on drift |
| reproducible-build | scripts/reproducible-build.sh (A4) | Art. 15 (cybersecurity) | CDR (EU) 2024/1774 change management | governance-engineers | installs dependencies in webapp, runs two builds, and compares output hashes |
| e2e trust invariants | tests/e2e/watermark.spec.ts (A2), pdoom.spec.ts (A3) | Art. 50 transparency (live since 2026-08-02) | Art. 10 protection | webapp-lane | pinned Playwright package from tests/e2e runs banner and p(doom) assertions against webapp |
| opa-pin-proposal | workflow_dispatch verifier (A6 companion) | supply-chain integrity (both) | CDR (EU) 2024/1774 cryptography/change control | security + governance-engineers | pin file filled only via quorum-approved PR; unverified bytes never execute |

## Runtime wiring

- The determinism scanner accepts an explicit source root for regression tests and ignores full-line comments while failing on executable matches.
- The crosswalk validator uses Ajv's Draft 2020-12 implementation to match `schemas/crosswalk.schema.json`.
- A7 derives comparable EU AI Act and DORA snapshots from `compliance/crosswalk.yaml` on both the base branch and pull-request head; it does not parse Git ref flags as file paths.
- A4 builds the `webapp/` Vite application twice after one dependency installation and compares the build artifacts. There is no root-level npm application manifest.
- A2/A3 install the pinned Playwright test package from `tests/e2e/` and start the webapp through the Playwright web server configuration.

## Quorum rules (Honor the Quorum)

- The OPA pin file and any gate threshold change require a PR with TWO approvals (engineering quorum).
- The workflow_dispatch pin job verifies the proposed checksum against the official OPA download and approves nothing itself; humans approve the PR.
- Action references in workflows are pinned to immutable SHAs by the neutral PR #218 lane before production use.

## Status

- WP-114 delivered the scripts fail-closed; WP-119 wires them. The Vercel deploy/deploy-netlify failures remain owned by the neutral PR #166 CI-repair workstream.
- Fictional governance simulation artefact; the gate wiring itself is real YAML and shell, the governance universe is simulated.
