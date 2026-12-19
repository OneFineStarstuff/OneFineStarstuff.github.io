import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const script = join(process.cwd(), 'scripts/oscal_diff.mjs');
const snapshot = { rev: '1165', regimes: { 'EU AI Act': ['EUAI-01'], DORA: ['DORA-01'] } };

test('snapshot diff detects changes and rejects missing regimes', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'gien-oscal-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const prev = join(dir, 'prev.json');
  const next = join(dir, 'next.json');
  writeFileSync(prev, JSON.stringify(snapshot));
  /** Run the diff CLI against the temporary snapshots and supplied flags. */
  const run = (...args) => spawnSync(process.execPath, [script, prev, next, ...args], { encoding: 'utf8' });
  writeFileSync(next, JSON.stringify(snapshot));
  const unchanged = run();
  assert.equal(unchanged.status, 0);
  assert.match(unchanged.stdout, /Delta_OSCAL: rev 1165 -> 1165 \(unchanged\), drift regimes: 0/);
  writeFileSync(next, JSON.stringify({ ...snapshot, regimes: { ...snapshot.regimes, DORA: ['DORA-02'] } }));
  const drift = run();
  assert.equal(drift.status, 2);
  assert.match(drift.stdout, /Delta_OSCAL DORA: \+1 \/ -1\n {2}\+ DORA-02\n {2}- DORA-01/);
  assert.equal(run('--allow').status, 0);
  writeFileSync(next, JSON.stringify({ rev: '1165', regimes: {} }));
  const invalid = run();
  assert.equal(invalid.status, 3);
  assert.match(invalid.stderr, /snapshot must contain unique control IDs/);
  writeFileSync(next, JSON.stringify({ ...snapshot, regimes: { ...snapshot.regimes, DORA: ['DORA-01', 'DORA-01'] } }));
  assert.equal(run().status, 3);
});

test('base mode rejects non-commit arguments', () => {
  const result = spawnSync(process.execPath, [script, '--base', 'origin/main'], { encoding: 'utf8' });
  assert.equal(result.status, 3);
});
