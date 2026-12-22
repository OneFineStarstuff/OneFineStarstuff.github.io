import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getProvenanceStatus,
  SIMULATED_PROVENANCE,
} from '../src/lib/provenance.mjs';

const claimedLiveEvidence = {
  state: 'LIVE-VERIFIED',
  source: 'authoritative telemetry provider',
  evidenceRef: 'urn:evidence:fixture:123',
  observedAt: '2026-12-22T08:30:00.000Z',
  verifiedAt: '2026-12-22T08:31:00.000Z',
  verifier: 'independent-verifier',
};

test('bundled demonstration data is always classified as SIMULATED', () => {
  assert.equal(getProvenanceStatus(SIMULATED_PROVENANCE), 'SIMULATED');
});

test('missing or malformed provenance fails closed as UNVERIFIED', () => {
  assert.equal(getProvenanceStatus(undefined), 'UNVERIFIED');
  assert.equal(getProvenanceStatus({ state: 'UNKNOWN' }), 'UNVERIFIED');
});

test('a frontend-only LIVE-VERIFIED claim remains UNVERIFIED even with metadata', () => {
  assert.equal(getProvenanceStatus(claimedLiveEvidence), 'UNVERIFIED');
});

test('a frontend-only LIVE-VERIFIED claim cannot be promoted by incomplete metadata', () => {
  const incomplete = { ...claimedLiveEvidence, verifier: '' };
  assert.equal(getProvenanceStatus(incomplete), 'UNVERIFIED');
});

test('future or contradictory timestamps do not change the fail-closed result', () => {
  const futureObservation = {
    ...claimedLiveEvidence,
    observedAt: '2026-12-22T10:00:00.000Z',
  };
  const verificationBeforeObservation = {
    ...claimedLiveEvidence,
    observedAt: '2026-12-22T08:40:00.000Z',
    verifiedAt: '2026-12-22T08:30:00.000Z',
  };

  assert.equal(getProvenanceStatus(futureObservation), 'UNVERIFIED');
  assert.equal(getProvenanceStatus(verificationBeforeObservation), 'UNVERIFIED');
});

test('non-live evidence states are preserved without being promoted to verified', () => {
  for (const state of ['REPORTED', 'PROPOSED', 'STALE', 'UNAVAILABLE']) {
    assert.equal(getProvenanceStatus({ state }), state);
  }
});
