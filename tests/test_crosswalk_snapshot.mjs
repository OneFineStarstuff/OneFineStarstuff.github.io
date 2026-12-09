import assert from 'node:assert/strict';
import test from 'node:test';
import { createOperationalSnapshot } from '../scripts/crosswalk_snapshot.mjs';

test('creates a sorted and stable EU AI Act and DORA snapshot', () => {
  const document = {
    catalog_rev: 1165,
    regimes: [
      {
        id: 'dora',
        controls: [{ id: 'DORA-02' }, { id: 'DORA-01' }, { id: 'DORA-01' }],
      },
      {
        id: 'eu-ai-act',
        controls: [{ id: 'EUAI-02' }, { id: 'EUAI-01' }],
      },
      {
        id: 'interstellar-accord',
        controls: [{ id: 'IAGA-01' }],
      },
    ],
  };

  assert.deepEqual(createOperationalSnapshot(document), {
    rev: '1165',
    regimes: {
      'EU AI Act': ['EUAI-01', 'EUAI-02'],
      DORA: ['DORA-01', 'DORA-02'],
    },
  });
});

test('rejects a missing focused regime rather than emitting incomplete evidence', () => {
  assert.throws(
    () => createOperationalSnapshot({ catalog_rev: '1165', regimes: [] }),
    /Missing required OSCAL regime or controls: eu-ai-act/,
  );
});
