import test from 'node:test';
import assert from 'node:assert/strict';
import {
  resolveProvenanceStatus,
  SIMULATED_PROVENANCE,
} from '../src/lib/provenance.mjs';

const now = '2026-12-22T09:00:00.000Z';

const reportedEvidence = {
  status: 'REPORTED',
  sourceId: 'fixture-source-01',
  observedAt: '2026-12-22T08:30:00.000Z',
  receivedAt: '2026-12-22T08:31:00.000Z',
  verificationId: null,
  verificationMethod: null,
  freshnessDeadline: '2026-12-22T10:00:00.000Z',
  reason: 'Source-reported observation; independent verification has not occurred.',
};

const claimedLiveEvidence = {
  ...reportedEvidence,
  status: 'LIVE_VERIFIED',
  verificationId: 'verification-receipt-01',
  verificationMethod: 'signature-validation',
  reason: 'Claimed signed verification; browser does not independently validate it.',
};

test('bundled demonstration data has a complete SIMULATED provenance record', () => {
  assert.equal(resolveProvenanceStatus(SIMULATED_PROVENANCE, now), 'SIMULATED');
  assert.equal(SIMULATED_PROVENANCE.sourceId, 'bundled-fixture-corpus');
  assert.equal(typeof SIMULATED_PROVENANCE.reason, 'string');
  assert.equal(SIMULATED_PROVENANCE.observedAt, null);
});

test('missing, malformed, unknown, and lifecycle-only states fail closed', () => {
  assert.equal(resolveProvenanceStatus(undefined, now), 'UNVERIFIED');
  assert.equal(resolveProvenanceStatus({ status: 'UNKNOWN' }, now), 'UNVERIFIED');
  assert.equal(resolveProvenanceStatus({ status: 'PROPOSED' }, now), 'UNVERIFIED');
  assert.equal(resolveProvenanceStatus({ status: 'REPORTED' }, now), 'UNVERIFIED');
});

test('a frontend-only LIVE_VERIFIED claim remains UNVERIFIED even with verifier metadata', () => {
  assert.equal(resolveProvenanceStatus(claimedLiveEvidence, now), 'UNVERIFIED');
});

test('valid source-reported evidence remains REPORTED, not verified', () => {
  assert.equal(resolveProvenanceStatus(reportedEvidence, now), 'REPORTED');
});

test('reported evidence with malformed or contradictory timestamps fails closed', () => {
  assert.equal(
    resolveProvenanceStatus({ ...reportedEvidence, observedAt: 'not-a-date' }, now),
    'UNVERIFIED',
  );
  assert.equal(
    resolveProvenanceStatus({
      ...reportedEvidence,
      observedAt: '2026-12-22T08:40:00.000Z',
      receivedAt: '2026-12-22T08:31:00.000Z',
    }, now),
    'UNVERIFIED',
  );
});

test('future observations and receipts fail closed', () => {
  assert.equal(
    resolveProvenanceStatus({
      ...reportedEvidence,
      observedAt: '2026-12-22T09:01:00.000Z',
      receivedAt: '2026-12-22T09:02:00.000Z',
    }, now),
    'UNVERIFIED',
  );

  assert.equal(
    resolveProvenanceStatus({
      ...reportedEvidence,
      receivedAt: '2026-12-22T09:01:00.000Z',
    }, now),
    'UNVERIFIED',
  );
});

test('a freshness deadline before or at receipt time resolves to STALE', () => {
  assert.equal(
    resolveProvenanceStatus({
      ...reportedEvidence,
      freshnessDeadline: '2026-12-22T08:30:00.000Z',
    }, now),
    'STALE',
  );
});

test('evidence past its freshness deadline resolves to STALE', () => {
  assert.equal(
    resolveProvenanceStatus({
      ...reportedEvidence,
      freshnessDeadline: '2026-12-22T08:59:59.999Z',
    }, now),
    'STALE',
  );
});

test('non-observational states are preserved without being promoted', () => {
  for (const status of ['STALE', 'UNAVAILABLE', 'UNVERIFIED']) {
    assert.equal(resolveProvenanceStatus({ status, reason: status }, now), status);
  }
});
