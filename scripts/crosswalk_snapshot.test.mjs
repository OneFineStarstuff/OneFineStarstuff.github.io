import assert from 'node:assert/strict';
import test from 'node:test';
import { createCrosswalkSnapshot } from './crosswalk_snapshot.mjs';
import { diffSnapshots } from './oscal_diff.mjs';

test('regime display-name changes do not create control drift', () => {
  const previous = createCrosswalkSnapshot({
    catalog_rev: '1165',
    regimes: [{ id: 'dora', name: 'DORA', controls: [{ id: 'DORA-01' }] }],
  });
  const next = createCrosswalkSnapshot({
    catalog_rev: '1165',
    regimes: [{
      id: 'dora',
      name: 'Digital Operational Resilience Act',
      controls: [{ id: 'DORA-01' }],
    }],
  });

  assert.deepEqual(JSON.parse(JSON.stringify(previous.regimes)), { dora: ['DORA-01'] });
  assert.deepEqual(JSON.parse(JSON.stringify(next.regimes)), { dora: ['DORA-01'] });
  assert.deepEqual(diffSnapshots(previous, next).changedRegimes, []);
});

test('legacy regime entries without IDs continue to use their names', () => {
  assert.deepEqual(JSON.parse(JSON.stringify(createCrosswalkSnapshot({
    catalog_rev: '1165',
    regimes: [{ name: 'Legacy framework', controls: [{ id: 'LEGACY-01' }] }],
  }))), {
    rev: '1165',
    regimes: { 'Legacy framework': ['LEGACY-01'] },
  });
});

test('rejects duplicate stable regime identifiers', () => {
  assert.throws(() => createCrosswalkSnapshot({
    catalog_rev: '1165',
    regimes: [
      { id: 'dora', name: 'DORA', controls: [] },
      { id: 'dora', name: 'DORA renamed', controls: [] },
    ],
  }), /duplicate regime identifier: dora/);
});
