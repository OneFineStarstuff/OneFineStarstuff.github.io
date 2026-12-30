# GIEN PQC assurance artifacts

**Status:** Proposed internal design artifacts for the fictional GIEN simulation.

- [Signed Evidence Envelope Contract](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE_CONTRACT.md) defines canonical signing input, payload binding, identity/key boundaries, external timestamp and retention receipts, verifier semantics, and acceptance criteria.
- [Envelope JSON Schema](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json) defines the structural envelope contract (JSON Schema Draft 2020-12).
- [Signature Profile Registry](GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json) lists candidate ML-DSA and SLH-DSA parameter sets. All entries remain unapproved for production; ML-KEM is explicitly excluded from signature use.
- [Design-only example](examples/design_only_signed_evidence_envelope.json) has no signature, no configured key, no executed RSI study, and no production claim.

## Validation

Run:

```bash
python -m scripts.validate_pqc_evidence_envelope --root .
python -m unittest discover -s tests -p 'test_validate_pqc_evidence_envelope.py' -v
```

These commands check artifact structure and registry consistency. They do **not** perform cryptographic verification, identity validation, trusted-time validation, retention read-back, or production authorization.
