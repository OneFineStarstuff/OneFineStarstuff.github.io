# Documentation Index

## Governance

- See `docs/governance/README.md` for the AGI/ASI governance blueprint,
  supporting templates, and linting notes used for G-SIFI policy artifacts.

## Recursive self-improvement research

- See [`docs/rsi/README.md`](rsi/README.md) for GIEN-RSI-01: claim-indexed
  RSI taxonomy, controlled experiment protocol, machine-readable experiment
  schema, draft governance policy, threat model, and independent-assurance
  report template.
- These are draft specifications for a bounded research demonstrator. They do
  not assert implemented runtime controls, completed experiments, regulatory
  certification, or production authorization.

## EU regulatory, PQC and RSI dossier

- See [GIEN / Sentinel EU Regulatory, Systemic-Risk, PQC and RSI Dossier — 31 December 2026](reports/GIEN_EU_PQC_RSI_DOSSIER_2026-12-31_INTERIM.md) for the interim 24-hour repository/CI review, EU legal-source register, PQC and RSI assurance gaps, simulated repository-priority proxy, remediation plan, templates and app-review questions.
- The dossier is an internal evidence-labelled assessment, not a legal opinion, conformity assessment, certification or regulatory filing. GIEN indices and synthetic dashboard values are explicitly simulated.

## Post-quantum signed evidence envelope

- See [docs/pqc-assurance/README.md](pqc-assurance/README.md) for the proposed GIEN signed-evidence envelope, signature-profile registry, schema, design-only example, and validation commands.
- The envelope contract separates content integrity, signature verification, signer identity and authority, trusted time, lineage, and retention evidence. This package does not implement cryptographic signing or verification, configure key custody, or establish WORM retention. The checked-in example carries no digital signature.

## Linting

- Markdown linting is enabled by default (`.markdownlint.json`).
- Long-form governance policy files are explicitly listed in
  `.markdownlintignore` to preserve dense regulatory tables/checklists.

## Validation Commands

- `scripts/lint_governance_docs.sh` verifies required ignore entries and lints
  governance index docs (`strict`, default).
- `scripts/lint_governance_docs.sh all` lints all governance Markdown files
  while honoring `.markdownlintignore`.
