import assert from 'node:assert/strict';
import test from 'node:test';
import { diffSnapshots, normalizeSnapshot } from './oscal_diff.mjs';

const base = {
  rev: '1165',
  regimes: {
    'EU AI Act': ['EUAI-01', 'EUAI-02'],
    DORA: ['DORA-01'],
    'Interstellar Accord': ['IAGA-01'],
  },
};

test('normalizes and sorts every regime and control identifier', () => {
  assert.deepEqual(normalizeSnapshot(base), {
    revision: '1165',
    regimes: {
      DORA: ['DORA-01'],
      'EU AI Act': ['EUAI-01', 'EUAI-02'],
      'Interstellar Accord': ['IAGA-01'],
    },
  });
});

test('detects added, removed, and entirely new regimes beyond the two legacy regimes', () => {
  const next = {
    rev: '1166',
    regimes: {
      'EU AI Act': ['EUAI-01', 'EUAI-03'],
      DORA: ['DORA-01', 'DORA-02'],
      'New Regional Framework': ['NRF-01'],
    },
  };
  assert.deepEqual(diffSnapshots(base, next), {
    previousRevision: '1165',
    nextRevision: '1166',
    changedRegimes: [
      { regime: 'DORA', added: ['DORA-02'], removed: [] },
      { regime: 'EU AI Act', added: ['EUAI-03'], removed: ['EUAI-02'] },
      { regime: 'Interstellar Accord', added: [], removed: ['IAGA-01'] },
      { regime: 'New Regional Framework', added: ['NRF-01'], removed: [] },
    ],
  });
});

test('does not classify a revision-only change as control drift', () => {
  assert.deepEqual(diffSnapshots(base, { ...base, rev: '1166' }), {
    previousRevision: '1165',
    nextRevision: '1166',
    changedRegimes: [],
  });
});

test('accepts legacy snapshots with object-valued control arrays', () => {
  assert.deepEqual(normalizeSnapshot({
    revision: 7,
    regimes: { DORA: [{ id: 'DORA-01' }] },
  }), { revision: '7', regimes: { DORA: ['DORA-01'] } });
});

test('rejects duplicate controls, blank IDs, and missing revisions', () => {
  assert.throws(() => normalizeSnapshot({ rev: '1', regimes: { DORA: ['DORA-01', 'DORA-01'] } }), /duplicate control IDs/);
  assert.throws(() => normalizeSnapshot({ rev: '1', regimes: { DORA: [' '] } }), /non-empty string ID/);
  assert.throws(() => normalizeSnapshot({ regimes: { DORA: ['DORA-01'] } }), /revision/);
});
