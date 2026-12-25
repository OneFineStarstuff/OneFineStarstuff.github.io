import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createEvidenceEnvelope,
  validateEvidenceEnvelopeGraph,
} from '../src/lib/evidenceEnvelope.mjs';

function makeEnvelope(evidenceId, parentEvidenceIds = [], processedAt = '2026-12-24T08:54:00.000Z') {
  return createEvidenceEnvelope({
    evidenceId,
    source: {
      sourceSystemId: 'internal-policy-corpus',
      sourceRecordId: evidenceId,
      sourceRevision: 'rev-1',
      sourceLocator: `urn:gien:evidence:${evidenceId}`,
    },
    timestamps: {
      observedAt: processedAt,
      retrievedAt: processedAt,
      processedAt,
    },
    content: {
      mediaType: 'application/json',
      byteLength: 64,
      digestAlgorithm: 'SHA-256',
      digestValue: 'a'.repeat(64),
    },
    privacy: {
      classification: 'INTERNAL',
      processingPurpose: 'Internal lineage validation test',
      jurisdiction: 'UNKNOWN',
    },
    retention: {
      policyRef: 'gien-test-retention-1',
    },
    lineage: {
      parentEvidenceIds,
      transformations: [],
    },
  });
}

test('accepts a closed acyclic lineage graph regardless of input order', () => {
  const parent = makeEnvelope('evd_parent_001', [], '2026-12-24T08:50:00.000Z');
  const child = makeEnvelope(
    'evd_child_001',
    ['evd_parent_001'],
    '2026-12-24T08:54:00.000Z',
  );

  assert.deepEqual(validateEvidenceEnvelopeGraph([child, parent]), []);
});

test('rejects parent references missing from the complete snapshot', () => {
  const child = makeEnvelope(
    'evd_child_001',
    ['evd_missing_001'],
    '2026-12-24T08:54:00.000Z',
  );

  assert.ok(
    validateEvidenceEnvelopeGraph([child]).some(error =>
      error.includes('references missing evidenceId: evd_missing_001'),
    ),
  );
});

test('rejects duplicate evidence identifiers in a snapshot', () => {
  const first = makeEnvelope('evd_duplicate_001');
  const second = makeEnvelope('evd_duplicate_001', [], '2026-12-24T08:55:00.000Z');

  assert.ok(
    validateEvidenceEnvelopeGraph([first, second]).some(error =>
      error.includes('duplicate evidenceId: evd_duplicate_001'),
    ),
  );
});

test('rejects cycles in the lineage graph', () => {
  const first = makeEnvelope(
    'evd_cycle_a_001',
    ['evd_cycle_b_001'],
    '2026-12-24T08:54:00.000Z',
  );
  const second = makeEnvelope(
    'evd_cycle_b_001',
    ['evd_cycle_a_001'],
    '2026-12-24T08:56:00.000Z',
  );

  assert.ok(
    validateEvidenceEnvelopeGraph([first, second]).some(error =>
      error.includes('lineage graph contains a cycle'),
    ),
  );
});

test('rejects a child processed before one of its parents', () => {
  const parent = makeEnvelope('evd_parent_001', [], '2026-12-24T08:58:00.000Z');
  const child = makeEnvelope(
    'evd_child_001',
    ['evd_parent_001'],
    '2026-12-24T08:54:00.000Z',
  );

  assert.ok(
    validateEvidenceEnvelopeGraph([parent, child]).some(error =>
      error.includes('cannot be processed before parent evd_parent_001'),
    ),
  );
});

test('rejects non-array snapshots', () => {
  assert.deepEqual(
    validateEvidenceEnvelopeGraph(null),
    ['envelopes must be an array representing a complete snapshot'],
  );
});


test('rejects snapshots above the evidence-envelope count budget', () => {
  assert.deepEqual(
    validateEvidenceEnvelopeGraph(new Array(10_001)),
    ['snapshot exceeds maximum of 10000 evidence envelopes'],
  );
});

test('rejects snapshots above the total lineage-edge budget', () => {
  const parents = Array.from(
    { length: 100 },
    (_, index) => `evd_missing_${String(index).padStart(3, '0')}`,
  );
  const envelope = makeEnvelope('evd_many_edges_001', parents);
  const repeatedSnapshot = Array.from({ length: 1001 }, () => envelope);

  assert.ok(
    validateEvidenceEnvelopeGraph(repeatedSnapshot).includes(
      'snapshot exceeds maximum of 100000 lineage references',
    ),
  );
});
