import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getProvenanceStatus,
  SIMULATED_PROVENANCE,
} from '../src/lib/provenance.mjs';

const NOW = Date.parse('2026-12-22T09:00:00.000Z');

const verifiedEvidence = {
  state: 'LIVE-VERIFIED',
  source: 'authoritative telemetry provider',
  evidenceRef: 'urn:evidence:fixture:123',
  observedAt: '2026-12-22T08:30:00.000Z',
  verifiedAt: '2026-12-22T08:31:00.000Z',
  verifier: 'independent-verifier',
};

test('bundled demonstration data is always classified as SIMULATED', () => {
  assert.equal(getProvenanceStatus(SIMULATED_PROVENANCE, { now: NOW }), 'SIMULATED');
});

test('missing provenance fails closed as UNVERIFIED', () => {
  assert.equal(getProvenanceStatus(undefined, { now: NOW }), 'UNVERIFIED');
  assert.equal(getProvenanceStatus({ state: 'LIVE-VERIFIED' }, { now: NOW }), 'UNVERIFIED');
});

test('live evidence requires a source, evidence reference, observation time and verifier', () => {
  assert.equal(getProvenanceStatus(verifiedEvidence, { now: NOW }), 'LIVE-VERIFIED');

  const missingVerifier = { ...verifiedEvidence, verifier: '' };
  assert.equal(getProvenanceStatus(missingVerifier, { now: NOW }), 'UNVERIFIED');
});

test('future or contradictory timestamps fail closed', () => {
  const futureObservation = {
    ...verifiedEvidence,
    observedAt: '2026-12-22T10:00:00.000Z',
  };
  const verificationBeforeObservation = {
    ...verifiedEvidence,
    observedAt: '2026-12-22T08:40:00.000Z',
    verifiedAt: '2026-12-22T08:30:00.000Z',
  };

  assert.equal(getProvenanceStatus(futureObservation, { now: NOW }), 'UNVERIFIED');
  assert.equal(getProvenanceStatus(verificationBeforeObservation, { now: NOW }), 'UNVERIFIED');
});

test('old live evidence is marked STALE instead of remaining verified', () => {
  assert.equal(
    getProvenanceStatus(verifiedEvidence, { now: NOW, maxAgeMs: 10 * 60 * 1000 }),
    'STALE',
  );
});

test('non-live evidence states are preserved without being promoted to verified', () => {
  for (const state of ['REPORTED', 'PROPOSED', 'STALE', 'UNAVAILABLE']) {
    assert.equal(getProvenanceStatus({ state }, { now: NOW }), state);
  }
});
