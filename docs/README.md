# Documentation Index

## Governance

- See `docs/governance/README.md` for the AGI/ASI governance blueprint,
  supporting templates, and linting notes used for G-SIFI policy artifacts.

## Post-quantum cryptographic assurance

- See [docs/pqc-assurance/README.md](pqc-assurance/README.md) for the proposed
  GIEN signed-evidence envelope, signature-profile registry, schema, design-only
  example, and validation commands.
- The envelope contract separates content integrity, signature verification,
  signer identity and authority, trusted time, lineage, and retention evidence.
  The WP-214 package does not implement cryptographic signing or verification,
  configure key custody, or establish WORM retention.

## Linting

- Markdown linting is enabled by default (`.markdownlint.json`).
- Long-form governance policy files are explicitly listed in
  `.markdownlintignore` to preserve dense regulatory tables/checklists.

## Validation Commands

- `scripts/lint_governance_docs.sh` verifies required ignore entries and lints
  governance index docs (strict, default).
- `scripts/lint_governance_docs.sh all` lints all governance Markdown files
  while honoring `.markdownlintignore`.
