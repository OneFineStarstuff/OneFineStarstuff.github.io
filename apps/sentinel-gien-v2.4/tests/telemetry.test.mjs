import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const readJson = async (path) =>
  JSON.parse(await readFile(new URL(path, import.meta.url), 'utf8'));

test('telemetry fixture declares simulation boundary', async () => {
  const telemetry = await readJson('../data/daily_telemetry.json');
  assert.equal(telemetry.environment, 'SIMULATION');
  assert.equal(telemetry.is_simulated, true);
  assert.match(telemetry.disclaimer, /SIMULATED/);
  assert.equal(telemetry.source.kind, 'REPOSITORY_SIMULATION_FIXTURE');
});

test('telemetry indices satisfy the contract ranges', async () => {
  const telemetry = await readJson('../data/daily_telemetry.json');
  const indices = telemetry.indices;
  for (const key of [
    's_sys',
    'g_sri',
    'c_sri',
    'cgr_i',
    'ccr_i',
    'g_sri_vii',
    'a_sri',
    'p_sri',
  ]) {
    assert.equal(typeof indices[key], 'number', `${key} must be numeric`);
    assert.ok(indices[key] >= 0 && indices[key] < 100);
  }
  assert.ok(indices.p_doom >= 0 && indices.p_doom <= 1);
  assert.ok(indices.p_doom_kernel >= 0 && indices.p_doom_kernel <= 1);
  assert.equal(typeof indices.delta_drift, 'number');
  assert.equal(typeof indices.delta_oscal, 'number');
});

test('control statuses stay within the unconnected vocabulary', async () => {
  const telemetry = await readJson('../data/daily_telemetry.json');
  assert.equal(telemetry.zkml.liveness_status, 'NOT_CONNECTED');
  assert.equal(telemetry.zkml.source_status, 'SIMULATED');
  assert.equal(telemetry.attestation.pcr_match_result, 'SIMULATED_TRUE');
  assert.equal(telemetry.attestation.source_status, 'SIMULATED');
  assert.equal(telemetry.pqc_ledger.object_lock_verification, 'NOT_CONNECTED');
  assert.equal(telemetry.pqc_ledger.merkle_dag_status, 'NOT_IMPLEMENTED');
  assert.equal(telemetry.rag.source_status, 'NOT_CONNECTED');
  assert.equal(telemetry.deployment.source_status, 'NOT_VERIFIED');
});
