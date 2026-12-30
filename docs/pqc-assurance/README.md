# GIEN PQC assurance artifacts

**Status:** Proposed internal design artifacts for the fictional GIEN simulation.

- [Signed Evidence Envelope Contract](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE_CONTRACT.md) defines canonical signing input, payload binding, identity/key boundaries, external timestamp and retention receipts, verifier semantics, and acceptance criteria.
- [Envelope JSON Schema](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json) defines the structural envelope contract (JSON Schema Draft 2020-12).
- [Signature Profile Registry](GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json) lists candidate ML-DSA and SLH-DSA parameter sets. All entries remain unapproved for production; ML-KEM is explicitly excluded from signature use.
- [Design-only example](examples/design_only_signed_evidence_envelope.json) has no signature, no configured key, no executed RSI study, and no production claim.

## Validation

Run `make pqc-envelope-check` to execute the structural validator and focused regression suite. The individual targets are `make pqc-envelope-validate` and `make pqc-envelope-test`.

These checks validate artifact structure and registry consistency. They do **not** perform cryptographic verification, identity validation, trusted-time validation, retention read-back, or production authorization.
