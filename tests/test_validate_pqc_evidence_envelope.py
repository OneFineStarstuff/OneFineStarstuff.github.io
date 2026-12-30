"""Regression tests for the GIEN PQC signed-evidence envelope contract."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any, ClassVar

from scripts.validate_pqc_evidence_envelope import (
    loads_json_no_duplicate_keys,
    validate_envelope_instance,
    validate_key_lifecycle_registry,
    validate_profile_registry,
    validate_signing_input_vector,
    validate_pqc_evidence_package,
)

ROOT = Path(__file__).resolve().parents[1]
PQC_DIR = ROOT / "docs" / "pqc-assurance"


class TestPqcEvidenceEnvelopePackage(unittest.TestCase):
    def test_validates_the_design_only_package(self) -> None:
        self.assertEqual(validate_pqc_evidence_package(ROOT), [])


class TestPqcEvidenceEnvelopeSchema(unittest.TestCase):
    schema: ClassVar[dict[str, Any]]
    example: ClassVar[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(
            (PQC_DIR / "GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json").read_text(
                encoding="utf-8"
            )
        )
        cls.example = json.loads(
            (
                PQC_DIR
                / "examples"
                / "design_only_signed_evidence_envelope.json"
            ).read_text(encoding="utf-8")
        )

    def test_accepts_the_explicit_design_only_fixture(self) -> None:
        self.assertEqual(validate_envelope_instance(self.schema, self.example), [])

    def test_rejects_a_malformed_sha384_payload_digest(self) -> None:
        envelope = copy.deepcopy(self.example)
        envelope["statement"]["payload"]["digest"]["value"] = "not-a-digest"

        self.assertTrue(validate_envelope_instance(self.schema, envelope))

    def test_rejects_ml_kem_as_a_signature_algorithm(self) -> None:
        envelope = copy.deepcopy(self.example)
        envelope["protected"]["signature_algorithm"] = "ML-KEM"
        envelope["protected"]["parameter_set"] = "ML-KEM-768"

        self.assertTrue(validate_envelope_instance(self.schema, envelope))

    def test_rejects_a_signature_parameter_set_from_the_wrong_family(self) -> None:
        envelope = copy.deepcopy(self.example)
        envelope["protected"]["signature_algorithm"] = "ML-DSA"
        envelope["protected"]["parameter_set"] = "SLH-DSA-SHA2-128s"

        self.assertTrue(validate_envelope_instance(self.schema, envelope))

    def test_design_only_envelope_must_not_contain_signature_bytes(self) -> None:
        envelope = copy.deepcopy(self.example)
        envelope["signature"] = {
            "encoding": "base64url-no-padding",
            "value": "c2ltdWxhdGVkLW5vdC1hLXNpZ25hdHVyZQ",
        }

        self.assertTrue(validate_envelope_instance(self.schema, envelope))

    def test_signed_envelope_requires_a_signature_object(self) -> None:
        envelope = copy.deepcopy(self.example)
        envelope["envelope_state"] = "signed"
        envelope["signature"] = None

        self.assertTrue(validate_envelope_instance(self.schema, envelope))

    def test_rejects_undeclared_top_level_fields(self) -> None:
        envelope = copy.deepcopy(self.example)
        envelope["self_approval"] = True

        self.assertTrue(validate_envelope_instance(self.schema, envelope))

    def test_rejects_duplicate_json_object_members(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicate JSON object member"):
            loads_json_no_duplicate_keys('{"protected":{"key_id":"a","key_id":"b"}}')




class TestPqcSigningInputVector(unittest.TestCase):
    def test_validates_reference_signing_input_vector(self) -> None:
        vector = json.loads(
            (
                PQC_DIR / "examples" / "signing_input_vector_v1.json"
            ).read_text(encoding="utf-8")
        )

        self.assertEqual(validate_signing_input_vector(vector), [])

    def test_rejects_modified_signing_input_digest(self) -> None:
        vector = json.loads(
            (
                PQC_DIR / "examples" / "signing_input_vector_v1.json"
            ).read_text(encoding="utf-8")
        )
        vector["expected"]["signing_input_sha384"] = "0" * 96

        self.assertTrue(validate_signing_input_vector(vector))


class TestPqcKeyLifecycleContract(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(
            (
                PQC_DIR / "GIEN_PQC_KEY_LIFECYCLE.schema.json"
            ).read_text(encoding="utf-8")
        )
        self.registry = json.loads(
            (
                PQC_DIR / "examples" / "design_only_key_lifecycle_registry.json"
            ).read_text(encoding="utf-8")
        )

    def test_accepts_design_only_empty_key_registry(self) -> None:
        self.assertEqual(
            validate_key_lifecycle_registry(self.registry, self.schema), []
        )

    def test_rejects_any_key_entry_in_design_only_registry(self) -> None:
        registry = copy.deepcopy(self.registry)
        registry["entries"] = [{"key_id": "DEMO-KEY", "key_status": "active"}]

        errors = validate_key_lifecycle_registry(registry, self.schema)

        self.assertTrue(errors)

    def test_rejects_configured_key_custody_claim_in_design_only_registry(self) -> None:
        registry = copy.deepcopy(self.registry)
        registry["governance"]["key_custody"] = "configured"

        errors = validate_key_lifecycle_registry(registry, self.schema)

        self.assertTrue(errors)


    def _configured_registry(
        self, key_status: str = "planned", parameter_set: str = "ML-DSA-65"
    ) -> dict[str, Any]:
        registry = copy.deepcopy(self.registry)
        registry["registry_state"] = "configured"
        registry["governance"] = {
            "provider_selection": "selected",
            "key_custody": "configured",
            "identity_binding": "configured",
            "revocation_service": "configured",
            "cryptographic_module_validation": "not_validated",
            "production_approval": False,
        }
        registry["assurance_limitations"] = [
            "lifecycle_event_authenticity_not_verified"
        ]
        registry["entries"] = [
            {
                "key_id": "KEY-TEST-001",
                "profile_id": "ML-DSA-65-FIPS204",
                "signature_algorithm": "ML-DSA",
                "parameter_set": parameter_set,
                "public_key_fingerprint_sha384": "0" * 96,
                "key_usage": "digital_signature",
                "key_status": key_status,
                "key_owner_principal": "test-key-owner",
                "key_provider_reference": "kms://placeholder/key/001",
                "lifecycle_events": [
                    {
                        "event_id": "00000000-0000-4000-8000-000000000214",
                        "sequence_number": 1,
                        "action": "created",
                        "previous_status": "none",
                        "resulting_status": key_status,
                        "event_time_claim": "2026-12-30T00:00:00Z",
                        "actor_principal_id": "test-key-admin",
                        "evidence_reference": "urn:design-only:event:001",
                    }
                ],
                "production_approved": False,
            }
        ]
        return registry

    def test_rejects_parameter_set_from_the_wrong_algorithm_family(self) -> None:
        registry = self._configured_registry(
            parameter_set="SLH-DSA-SHA2-128s"
        )

        errors = validate_key_lifecycle_registry(registry, self.schema)

        self.assertTrue(errors)

    def test_revoked_key_requires_a_revocation_record(self) -> None:
        registry = self._configured_registry(key_status="revoked")

        errors = validate_key_lifecycle_registry(registry, self.schema)

        self.assertTrue(errors)


class TestPqcSignatureProfileRegistry(unittest.TestCase):
    def test_registry_and_schema_profiles_are_consistent(self) -> None:
        schema = json.loads(
            (PQC_DIR / "GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json").read_text(
                encoding="utf-8"
            )
        )
        registry = json.loads(
            (PQC_DIR / "GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(validate_profile_registry(registry, schema), [])

    def test_registry_rejects_key_establishment_as_signature_use(self) -> None:
        registry = json.loads(
            (PQC_DIR / "GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json").read_text(
                encoding="utf-8"
            )
        )
        registry["profiles"][0]["intended_use"] = "key_establishment"

        self.assertTrue(validate_profile_registry(registry, {}))


    def test_registry_rejects_non_string_signature_algorithm(self) -> None:
        registry = json.loads(
            (PQC_DIR / "GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json").read_text(
                encoding="utf-8"
            )
        )
        registry["profiles"][0]["signature_algorithm"] = []

        errors = validate_profile_registry(registry, {})

        self.assertTrue(errors)

    def test_registry_rejects_non_string_parameter_set(self) -> None:
        registry = json.loads(
            (PQC_DIR / "GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json").read_text(
                encoding="utf-8"
            )
        )
        registry["profiles"][0]["parameter_set"] = []

        errors = validate_profile_registry(registry, {})

        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
