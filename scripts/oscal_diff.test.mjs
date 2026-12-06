import assert from 'node:assert/strict';
import test from 'node:test';
import { diffSnapshots, normalizeSnapshot } from './oscal_diff.mjs';

const base = {
  version: '0.1.0',
  catalog_rev: '1165',
  regimes: [
    { name: 'EU AI Act', controls: [{ id: 'EUAI-01' }, { id: 'EUAI-02' }] },
    { name: 'DORA', controls: [{ id: 'DORA-01' }] },
    { name: 'Fictional Accord', controls: [{ id: 'IAGA-01' }] },
  ],
};

test('normalizes repository-shaped crosswalk data', () => {
  assert.deepEqual(normalizeSnapshot(base), {
    revision: '1165',
    regimes: {
      DORA: ['DORA-01'],
      'EU AI Act': ['EUAI-01', 'EUAI-02'],
      'Fictional Accord': ['IAGA-01'],
    },
  });
});

test('detects additions and removals across every regime', () => {
  const next = {
    ...base,
    catalog_rev: '1166',
    regimes: [
      { name: 'EU AI Act', controls: [{ id: 'EUAI-01' }, { id: 'EUAI-03' }] },
      { name: 'DORA', controls: [{ id: 'DORA-01' }, { id: 'DORA-02' }] },
      { name: 'New regime', controls: [{ id: 'NEW-01' }] },
    ],
  };
  assert.deepEqual(diffSnapshots(base, next), {
    previousRevision: '1165',
    nextRevision: '1166',
    changedRegimes: [
      { regime: 'DORA', added: ['DORA-02'], removed: [] },
      { regime: 'EU AI Act', added: ['EUAI-03'], removed: ['EUAI-02'] },
      { regime: 'Fictional Accord', added: [], removed: ['IAGA-01'] },
      { regime: 'New regime', added: ['NEW-01'], removed: [] },
    ],
  });
});

test('supports legacy JSON object snapshots', () => {
  assert.deepEqual(
    normalizeSnapshot({
      rev: '1165',
      regimes: { DORA: ['DORA-01'], 'EU AI Act': ['EUAI-01'] },
    }),
    {
      revision: '1165',
      regimes: { DORA: ['DORA-01'], 'EU AI Act': ['EUAI-01'] },
    },
  );
});

test('rejects malformed controls instead of silently omitting them', () => {
  assert.throws(
    () => normalizeSnapshot({ catalog_rev: '1165', regimes: [{ name: 'DORA', controls: 'DORA-01' }] }),
    /controls must be an array/,
  );
});

test('rejects duplicate control IDs and regime names', () => {
  assert.throws(
    () => normalizeSnapshot({ catalog_rev: '1165', regimes: [{ name: 'DORA', controls: ['DORA-01', 'DORA-01'] }] }),
    /duplicate control IDs/,
  );
  assert.throws(
    () => normalizeSnapshot({ catalog_rev: '1165', regimes: [{ name: 'DORA', controls: [] }, { name: 'DORA', controls: [] }] }),
    /duplicate regime name/,
  );
});

test('revision-only changes do not count as control drift', () => {
  assert.deepEqual(
    diffSnapshots(base, { ...base, catalog_rev: '1166' }),
    { previousRevision: '1165', nextRevision: '1166', changedRegimes: [] },
  );
});
