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

## Linting

- Markdown linting is enabled by default (`.markdownlint.json`).
- Long-form governance policy files are explicitly listed in
  `.markdownlintignore` to preserve dense regulatory tables/checklists.

## Validation Commands

- `scripts/lint_governance_docs.sh` verifies required ignore entries and lints
  governance index docs (`strict`, default).
- `scripts/lint_governance_docs.sh all` lints all governance Markdown files
  while honoring `.markdownlintignore`.
