import test from 'node:test';
import assert from 'node:assert/strict';
import { createSimulatedArtifact } from '../src/lib/simulatedArtifact.mjs';
import { SIMULATED_PROVENANCE } from '../src/lib/provenance.mjs';

const sgrRecord = {
  id: 'SGR-031',
  exhibitsInCirculation: 12,
  exhibitsTotal: 12,
};

test('wraps a fictional tracker as simulated data with a separate lifecycle state', () => {
  const artifact = createSimulatedArtifact({
    artifactType: 'GIEN_SGR031_PREASSEMBLY',
    lifecycleStatus: 'PROPOSED',
    provenance: SIMULATED_PROVENANCE,
    record: sgrRecord,
  });

  assert.equal(artifact.dataStatus, 'SIMULATED');
  assert.equal(artifact.lifecycleStatus, 'PROPOSED');
  assert.equal(artifact.provenance.status, 'SIMULATED');
  assert.equal(artifact.record, sgrRecord);
  assert.match(artifact.disclaimer, /not an observed record/i);
});

test('defaults lifecycle status to PROPOSED without changing provenance', () => {
  const artifact = createSimulatedArtifact({
    artifactType: 'GIEN_DEMO_RECORD',
    provenance: SIMULATED_PROVENANCE,
    record: sgrRecord,
  });

  assert.equal(artifact.lifecycleStatus, 'PROPOSED');
  assert.equal(artifact.dataStatus, 'SIMULATED');
});

test('rejects lifecycle labels outside the lifecycle vocabulary', () => {
  assert.throws(() => createSimulatedArtifact({
    artifactType: 'GIEN_DEMO_RECORD',
    lifecycleStatus: 'COMPLIANT',
    provenance: SIMULATED_PROVENANCE,
    record: sgrRecord,
  }), /lifecycleStatus/);
});

test('refuses to package reported or unverified records as simulated fixtures', () => {
  assert.throws(() => createSimulatedArtifact({
    artifactType: 'GIEN_DEMO_RECORD',
    provenance: { ...SIMULATED_PROVENANCE, status: 'REPORTED' },
    record: sgrRecord,
  }), /SIMULATED provenance/);
});

test('rejects invalid artifact types and non-object records', () => {
  assert.throws(() => createSimulatedArtifact({
    artifactType: '',
    provenance: SIMULATED_PROVENANCE,
    record: sgrRecord,
  }), /artifactType/);

  assert.throws(() => createSimulatedArtifact({
    artifactType: 'GIEN_DEMO_RECORD',
    provenance: SIMULATED_PROVENANCE,
    record: null,
  }), /record/);
});
