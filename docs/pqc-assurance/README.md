# GIEN PQC assurance artifacts

**Status:** Proposed internal design artifacts for the fictional GIEN simulation.

- [Signed Evidence Envelope Contract](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE_CONTRACT.md) defines canonical signing input, payload binding, identity/key boundaries, external timestamp and retention receipts, verifier semantics, and acceptance criteria.
- [Envelope JSON Schema](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json) defines the structural envelope contract (JSON Schema Draft 2020-12).
- [Signature Profile Registry](GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json) lists candidate ML-DSA and SLH-DSA parameter sets. All entries remain unapproved for production; ML-KEM is explicitly excluded from signature use.
- [Key Lifecycle Schema](GIEN_PQC_KEY_LIFECYCLE.schema.json) defines future key inventory, rotation, suspension, expiry, revocation, and destruction evidence.
- [Design-only envelope example](examples/design_only_signed_evidence_envelope.json) has no signature, no configured key, no executed RSI study, and no production claim.
- [Design-only key registry](examples/design_only_key_lifecycle_registry.json) has zero key entries; key custody, identity binding, and revocation service remain unconfigured.
- [Signing-input composition vector](examples/signing_input_vector_v1.json) pins a constrained RFC 8785-style preimage and SHA-384 digest for regression checks; it contains no signature and is not a cryptographic known-answer test.

## Validation

Run `make pqc-envelope-check` to execute the structural validator and focused regression suite. The individual targets are `make pqc-envelope-validate` and `make pqc-envelope-test`.

The focused GitHub Actions workflow runs for pull requests and pushes to `main` when the package, validator, tests, or Makefile changes. These checks validate artifact structure and registry consistency. They do **not** perform cryptographic verification, identity validation, trusted-time validation, retention read-back, or production authorization.
