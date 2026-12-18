package egrc.fail_closed

import rego.v1

valid_evidence := {
  "merkle_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "chain_linked": true,
}

test_allow_complete_quorum_and_evidence if {
  allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": valid_evidence,
  }
}

test_deny_absent_quorum_proof if {
  not allow with input as {
    "evidence_bundle": valid_evidence,
  }
}

test_deny_quorum_proof_without_status if {
  not allow with input as {
    "quorum_proof": {},
    "evidence_bundle": valid_evidence,
  }
}

test_deny_quorum_proof_with_non_string_status if {
  not allow with input as {
    "quorum_proof": {"status": 1},
    "evidence_bundle": valid_evidence,
  }
}

test_deny_invalid_quorum_status if {
  not allow with input as {
    "quorum_proof": {"status": "PENDING"},
    "evidence_bundle": valid_evidence,
  }
}

test_deny_absent_evidence_bundle if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
  }
}

test_deny_non_object_evidence_bundle if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": [],
  }
}

test_deny_evidence_bundle_without_merkle_root if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": {"chain_linked": true},
  }
}

test_deny_malformed_merkle_root if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": {
      "merkle_root": "0xABC",
      "chain_linked": true,
    },
  }
}

test_deny_unlinked_evidence_bundle if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": {
      "merkle_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
      "chain_linked": false,
    },
  }
}

test_deny_evidence_bundle_without_chain_link_flag if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": {
      "merkle_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
    },
  }
}

test_deny_evidence_bundle_with_non_boolean_chain_link_flag if {
  not allow with input as {
    "quorum_proof": {"status": "VALID"},
    "evidence_bundle": {
      "merkle_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
      "chain_linked": "true",
    },
  }
}
