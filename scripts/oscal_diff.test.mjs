import test from 'node:test';
import assert from 'node:assert/strict';
import { diffSnapshots, normalizeSnapshot } from './oscal_diff.mjs';

const baseCrosswalk = {
  version: '0.1.0',
  catalog_rev: '1165',
  regimes: [
    {
      name: 'EU AI Act',
      controls: [{ id: 'EUAI-01' }, { id: 'EUAI-02' }],
    },
    {
      name: 'DORA',
      controls: [{ id: 'DORA-01' }],
    },
    {
      name: 'Interstellar AI Governance Accord',
      controls: [{ id: 'IAGA-01' }],
    },
  ],
};

test('normalizes the repository YAML crosswalk into sorted regime snapshots', () => {
  const snapshot = normalizeSnapshot(baseCrosswalk);
  assert.deepEqual(snapshot, {
    revision: '1165',
    regimes: {
      DORA: ['DORA-01'],
      'EU AI Act': ['EUAI-01', 'EUAI-02'],
      'Interstellar AI Governance Accord': ['IAGA-01'],
    },
  });
});

test('detects added and removed controls for every regime', () => {
  const previous = normalizeSnapshot(baseCrosswalk);
  const next = normalizeSnapshot({
    ...baseCrosswalk,
    catalog_rev: '1166',
    regimes: [
      {
        name: 'EU AI Act',
        controls: [{ id: 'EUAI-01' }, { id: 'EUAI-03' }],
      },
      {
        name: 'DORA',
        controls: [{ id: 'DORA-01' }, { id: 'DORA-02' }],
      },
      {
        name: 'New regime',
        controls: [{ id: 'NEW-01' }],
      },
    ],
  });

  assert.deepEqual(diffSnapshots(previous, next), {
    previousRevision: '1165',
    nextRevision: '1166',
    changedRegimes: [
      { regime: 'DORA', added: ['DORA-02'], removed: [] },
      { regime: 'EU AI Act', added: ['EUAI-03'], removed: ['EUAI-02'] },
      { regime: 'Interstellar AI Governance Accord', added: [], removed: ['IAGA-01'] },
      { regime: 'New regime', added: ['NEW-01'], removed: [] },
    ],
  });
});

test('supports existing JSON snapshot objects used by earlier tooling', () => {
  assert.deepEqual(
    normalizeSnapshot({
      rev: '1165',
      regimes: { DORA: ['DORA-01', 'DORA-02'] },
    }),
    {
      revision: '1165',
      regimes: { DORA: ['DORA-01', 'DORA-02'] },
    },
  );
});

test('rejects malformed regimes instead of silently omitting controls', () => {
  assert.throws(
    () => normalizeSnapshot({ catalog_rev: '1165', regimes: [{ name: 'DORA', controls: 'DORA-01' }] }),
    /controls must be an array/,
  );
});

test('reports no changes when only the revision label changes', () => {
  const previous = normalizeSnapshot(baseCrosswalk);
  const next = normalizeSnapshot({ ...baseCrosswalk, catalog_rev: '1166' });
  assert.deepEqual(diffSnapshots(previous, next), {
    previousRevision: '1165',
    nextRevision: '1166',
    changedRegimes: [],
  });
});
