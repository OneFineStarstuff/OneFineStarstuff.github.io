# OPA pin-fill quorum ticket (lever L-Q2027-Q1-01) - WP-185

**Status:** OPEN (pin file unfilled, fail-closed) | **Opened:** 2026-12-16 | **Owners:** security + governance-engineers (quorum) | **Wave:** Q1 2027 lever

> **FICTIONAL SIMULATION NOTICE:** this ticket is a fictional governance-simulation scaffold for the GIEN supervisory console. The quorum mechanics, fail-closed pinning, and verification steps describe real supply-chain engineering practice; every governance universe reference is simulated.

## 1. Background

- A6 (WP-114) delivered scripts/opa_pin.sh + scripts/opa-pinned.sha256 fail-closed: while version= or sha256= is empty, every consumer exits nonzero and no OPA bytes execute (docs/ci-trust-backbone.md, A6).
- docs/ci-trust-gates.md (WP-119) requires the pin file to be filled only via a quorum-approved PR. The opa-pin-proposal workflow_dispatch verifier recomputes the checksum against the official OPA download and approves nothing itself; humans approve.
- Gate provenance: WP-163 pinned gien-trust-gates, runnable-assurance, and opa-pin-proposal to immutable SHAs; floating tags are rejected by organization policy before a job starts.

## 2. Ticket

- Lever: L-Q2027-Q1-01 (fill the operational OPA pin via quorum during Q1 2027).
- Deliverable: exactly one quorum-approved PR that fills scripts/opa-pinned.sha256 with version=<OPA release tag> and sha256=<official checksum for the release artifact the CI job downloads>.
- Quorum: TWO approvals from two distinct reviewers across security and governance-engineers. One approval is never sufficient, including for expedited security fixes.
- Out of scope for the same PR: any gate threshold change, workflow edit, or dependency bump. Those need their own quorum PRs.

## 3. Pin-fill runbook

1. Open a proposal PR touching ONLY scripts/opa-pinned.sha256. Fill version and sha256 from the official Open Policy Agent checksums page for the pinned release and the artifact variant the CI job downloads.
2. Run the opa-pin-proposal workflow_dispatch job. It downloads the official release bytes, recomputes sha256, and posts the comparison to the job summary. The job approves nothing.
3. Collect TWO distinct quorum approvals. Reviewers verify the diff contains exactly the two pin lines and that the checksum string matches the official page character for character.
4. Squash-merge with the expectedHeadSha guard, then confirm the next CI run prints the verified pin and the OPA bundle checksum built from compliance/ into the job summary.
5. If any check mismatches: revert the pin lines to empty (restoring fail-closed), reopen the ticket, and record the mismatch in the PR thread.

## 4. Acceptance criteria

- [ ] PR diff touches only scripts/opa-pinned.sha256.
- [ ] Checksum matches the official OPA checksums page exactly.
- [ ] Two approvals from two distinct quorum reviewers.
- [ ] CI green: pin verified, bundle built from compliance/, bundle checksum printed to the job summary.
- [ ] No unverified bytes executed at any point (fail-closed history preserved end to end).

## 5. Honesty model

- Real-world citations (REAL-CITATION): supply-chain change control maps to CDR (EU) 2024/1774 cryptography/change-control expectations and EU AI Act Art. 15 (robustness) / Art. 6 risk management, as recorded in the docs/ci-trust-gates.md gate table.
- All GIEN / Omni-Sentinel governance values are fictional simulated placeholders; the pin mechanics and shell gates are real engineering.
