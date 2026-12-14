import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

let server = null;
let exports = null;
let drills = null;

before(async () => {
  server = await createServer({
    root: fileURLToPath(new URL('..', import.meta.url)),
    configFile: false,
    server: { middlewareMode: true },
    appType: 'custom'
  });
  exports = await server.ssrLoadModule('/src/lib/export.ts');
  ({ DRILLS: drills } = await server.ssrLoadModule('/src/data/drills.ts'));
});

after(async () => {
  if (server) await server.close();
});

test('supervisor drill dataset and serialized exports contain only identifiers, outcomes and bands', () => {
  const dataset = exports.buildDrillsDataset('supervisor');
  assert.deepEqual(dataset.columns, ['Drill ID', 'Outcome', 'Band']);
  assert.deepEqual(dataset.rows, drills.map((drill) => [drill.id, drill.outcome, drill.band]));
  const csv = exports.toCsv(dataset);
  const json = JSON.parse(exports.toJson(dataset));
  assert.equal(csv.split('\r\n')[0], 'Drill ID,Outcome,Band');
  assert.deepEqual(json.records, drills.map((drill) => ({
    'Drill ID': drill.id,
    Outcome: drill.outcome,
    Band: drill.band
  })));
  for (const drill of drills) {
    for (const value of [drill.name, drill.note, drill.target, drill.replayDeterminism]) {
      assert.ok(!csv.includes(value));
      assert.ok(!JSON.stringify(json).includes(value));
    }
  }
});

test('supervisor PDF renders the restricted dataset', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'gien-export-'));
  try {
    const dataset = { ...exports.buildDrillsDataset('supervisor'), name: join(directory, 'drills') };
    await exports.downloadPdf(dataset);
    const pdf = (await readFile(join(directory, 'drills.pdf'))).toString('latin1');
    assert.ok(pdf.startsWith('%PDF-'));
    assert.ok(pdf.includes(drills[0].id));
    for (const drill of drills) {
      assert.ok(!pdf.includes(drill.note));
      assert.ok(!pdf.includes(drill.name));
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

/** Assert that a non-supervisor role retains the full drill export details. */
function assertFullDrillExport(role) {
  const dataset = exports.buildDrillsDataset(role);
  assert.deepEqual(dataset.columns, ['Drill', 'Date', 'Mode', 'Outcome', 'Convergence', 'Target', 'Replay determinism', 'Band', 'Note']);
  assert.deepEqual(dataset.rows, drills.map((drill) => [
    `${drill.id} ${drill.name}`,
    drill.date,
    drill.mode,
    drill.outcome,
    drill.convergence || '-',
    drill.target,
    drill.replayDeterminism,
    drill.band,
    drill.note
  ]));
  assert.equal(JSON.parse(exports.toJson(dataset)).records[0].Note, drills[0].note);
  assert.ok(exports.toCsv(dataset).includes(drills[0].note));
}

test('engineer drill exports retain full details', () => {
  assertFullDrillExport('engineer');
});

test('educational drill exports retain full details', () => {
  assertFullDrillExport('educational');
});
