package egrc.fail_closed

import rego.v1

# I-9 (+ I-4, I-5): any missing, malformed, or failed input denies the
# transition. Allow is derived only from positively validated input fields.
# FICTIONAL GOVERNANCE SIMULATION.

default allow := false

quorum_proof_is_object if {
  is_object(input.quorum_proof)
}

quorum_proof_status_is_string if {
  quorum_proof_is_object
  is_string(input.quorum_proof.status)
}

quorum_proof_is_valid if {
  quorum_proof_status_is_string
  input.quorum_proof.status == "VALID"
}

evidence_bundle_is_object if {
  is_object(input.evidence_bundle)
}

merkle_root_is_string if {
  evidence_bundle_is_object
  is_string(input.evidence_bundle.merkle_root)
}

merkle_root_is_valid if {
  merkle_root_is_string
  regex.match("^0x[0-9a-f]{64}$", input.evidence_bundle.merkle_root)
}

chain_link_is_valid if {
  evidence_bundle_is_object
  input.evidence_bundle.chain_linked == true
}

deny contains msg if {
  not quorum_proof_is_object
  msg := "I-9: quorum proof absent or not an object"
}

deny contains msg if {
  quorum_proof_is_object
  not quorum_proof_status_is_string
  msg := "I-9: quorum proof status absent or not a string"
}

deny contains msg if {
  quorum_proof_status_is_string
  input.quorum_proof.status != "VALID"
  msg := sprintf("I-9: quorum proof status %s", [input.quorum_proof.status])
}

deny contains msg if {
  not evidence_bundle_is_object
  msg := "I-9: evidence bundle reference absent or not an object"
}

deny contains msg if {
  evidence_bundle_is_object
  not merkle_root_is_string
  msg := "I-4/I-9: merkle_root absent or not a string"
}

deny contains msg if {
  merkle_root_is_string
  not merkle_root_is_valid
  msg := "I-4/I-9: merkle_root is not 0x plus exactly 64 lowercase hex characters"
}

deny contains msg if {
  evidence_bundle_is_object
  not chain_link_is_valid
  msg := "I-5/I-9: evidence bundle is not chain-linked to the prior window root"
}

allow if {
  quorum_proof_is_valid
  merkle_root_is_valid
  chain_link_is_valid
  count(deny) == 0
}
