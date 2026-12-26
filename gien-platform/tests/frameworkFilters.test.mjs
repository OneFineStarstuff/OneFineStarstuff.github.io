import test from 'node:test';
import assert from 'node:assert/strict';
import { filterFrameworkFixtures } from '../src/lib/frameworkFilters.mjs';

const fixtures = [
  { id: 'eu-ai-act', family: 'ai', status: 'SIMULATED' },
  { id: 'dora', family: 'operational', status: 'SIMULATED' },
  { id: 'gdpr', family: 'privacy', status: 'SIMULATED' },
  { id: 'nist-ai-rmf', family: 'ai', status: 'SIMULATED' },
];

test('returns every fixture when the family filter is all', () => {
  assert.deepEqual(filterFrameworkFixtures(fixtures), fixtures);
  assert.deepEqual(filterFrameworkFixtures(fixtures, 'all'), fixtures);
});

test('filters by framework family without changing fixture status or order', () => {
  assert.deepEqual(filterFrameworkFixtures(fixtures, 'ai'), [
    { id: 'eu-ai-act', family: 'ai', status: 'SIMULATED' },
    { id: 'nist-ai-rmf', family: 'ai', status: 'SIMULATED' },
  ]);
});

test('rejects unsupported family filters rather than silently returning an empty table', () => {
  assert.throws(
    () => filterFrameworkFixtures(fixtures, 'non-existent'),
    /supported framework family/,
  );
});

test('rejects non-array catalogue input', () => {
  assert.throws(() => filterFrameworkFixtures(null), /must be an array/);
});
