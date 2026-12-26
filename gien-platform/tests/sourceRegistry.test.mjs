import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SOURCE_REGISTRY,
  resolveConnectorReadiness,
  validateSourceRegistry,
} from '../src/lib/sourceRegistry.mjs';

const clone = value => JSON.parse(JSON.stringify(value));

test('default registry accurately records that no source strategy is selected', () => {
  assert.deepEqual(validateSourceRegistry(DEFAULT_SOURCE_REGISTRY), []);
  assert.equal(DEFAULT_SOURCE_REGISTRY.strategyStatus, 'NOT_SELECTED');
  assert.equal(DEFAULT_SOURCE_REGISTRY.connectorStatus, 'NOT_CONFIGURED');
  assert.equal(DEFAULT_SOURCE_REGISTRY.ingestionEnabled, false);
  assert.equal(resolveConnectorReadiness(DEFAULT_SOURCE_REGISTRY), 'NOT_CONFIGURED');
});

test('a connector cannot be reported ready when the source strategy is unselected', () => {
  const registry = clone(DEFAULT_SOURCE_REGISTRY);
  registry.connectorStatus = 'CONNECTED';
  registry.ingestionEnabled = true;
  assert.ok(validateSourceRegistry(registry).length > 0);
  assert.equal(resolveConnectorReadiness(registry), 'UNVERIFIED');
});

test('selected sources in CONFIGURED state require an identifier and HTTPS endpoint', () => {
  const registry = {
    ...clone(DEFAULT_SOURCE_REGISTRY),
    strategyStatus: 'SELECTED',
    connectorStatus: 'CONFIGURED',
  };
  assert.ok(validateSourceRegistry(registry).some(error => error.includes('sourceSystemId')));
  assert.ok(validateSourceRegistry(registry).some(error => error.includes('endpointReference')));
  assert.equal(resolveConnectorReadiness(registry), 'UNVERIFIED');
});

test('endpoint references reject query strings and fragments', () => {
  for (const endpointReference of [
    'https://registry.example.test/api?access_token=secret',
    'https://registry.example.test/api#credential',
    'https://registry.example.test/api?',
    'https://registry.example.test/api#',
  ]) {
    const registry = {
      ...clone(DEFAULT_SOURCE_REGISTRY),
      strategyStatus: 'SELECTED',
      connectorStatus: 'CONFIGURED',
      sourceSystemId: 'approved-registry',
      endpointReference,
      credentialReference: 'secret://gien/registry-reader',
      ingestionEnabled: false,
    };
    assert.ok(validateSourceRegistry(registry).some(error => error.includes('endpointReference')));
    assert.equal(resolveConnectorReadiness(registry), 'UNVERIFIED');
  }
});

test('ingestion remains disabled until a connector is connected', () => {
  const registry = {
    ...clone(DEFAULT_SOURCE_REGISTRY),
    strategyStatus: 'SELECTED',
    connectorStatus: 'CONFIGURED',
    sourceSystemId: 'approved-registry',
    endpointReference: 'https://registry.example.test/api',
    credentialReference: 'secret://gien/registry-reader',
    ingestionEnabled: true,
  };
  assert.ok(validateSourceRegistry(registry).some(error => error.includes('ingestionEnabled')));
  assert.equal(resolveConnectorReadiness(registry), 'UNVERIFIED');
});

test('credential references must be vault references, never raw credentials', () => {
  const registry = {
    ...clone(DEFAULT_SOURCE_REGISTRY),
    strategyStatus: 'SELECTED',
    connectorStatus: 'CONFIGURED',
    sourceSystemId: 'approved-registry',
    endpointReference: 'https://registry.example.test/api',
    credentialReference: 'sk_live_do_not_store_me',
    ingestionEnabled: false,
  };
  assert.ok(validateSourceRegistry(registry).some(error => error.includes('credentialReference')));
  assert.equal(resolveConnectorReadiness(registry), 'UNVERIFIED');
});

test('connected registry requires valid health and sync timestamps', () => {
  const registry = {
    ...clone(DEFAULT_SOURCE_REGISTRY),
    strategyStatus: 'SELECTED',
    connectorStatus: 'CONNECTED',
    sourceSystemId: 'approved-registry',
    endpointReference: 'https://registry.example.test/api',
    credentialReference: 'secret://gien/registry-reader',
    ingestionEnabled: false,
    healthCheckAt: '2026-12-23T09:00:00.000Z',
    lastSuccessfulSyncAt: '2026-12-23T09:01:00.000Z',
  };
  assert.ok(validateSourceRegistry(registry).some(error => error.includes('later than healthCheckAt')));
  registry.lastSuccessfulSyncAt = '2026-12-23T08:59:00.000Z';
  assert.deepEqual(validateSourceRegistry(registry), []);
  assert.equal(resolveConnectorReadiness(registry), 'CONNECTED');
});

test('unknown fields and malformed input fail closed', () => {
  const registry = { ...clone(DEFAULT_SOURCE_REGISTRY), apiKey: 'must-not-be-here' };
  assert.ok(validateSourceRegistry(registry).some(error => error.includes('unexpected field')));
  assert.ok(validateSourceRegistry(null).length > 0);
  assert.equal(resolveConnectorReadiness(null), 'UNVERIFIED');
});


test('frontend source registry never authorizes ingestion, even for a connected connector', () => {
  const registry = {
    ...clone(DEFAULT_SOURCE_REGISTRY),
    strategyStatus: 'SELECTED',
    connectorStatus: 'CONNECTED',
    ingestionEnabled: true,
    sourceSystemId: 'approved-registry',
    endpointReference: 'https://registry.example.test/api',
    credentialReference: 'secret://gien/registry-reader',
    healthCheckAt: '2026-12-25T08:00:00.000Z',
    lastSuccessfulSyncAt: '2026-12-25T07:59:00.000Z',
  };

  assert.ok(
    validateSourceRegistry(registry).some(error => error.includes('ingestionEnabled must remain false')),
  );
  assert.equal(resolveConnectorReadiness(registry), 'UNVERIFIED');
});
