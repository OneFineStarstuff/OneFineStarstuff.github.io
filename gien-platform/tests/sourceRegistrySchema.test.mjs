import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  DEFAULT_SOURCE_REGISTRY,
  validateSourceRegistry,
} from '../src/lib/sourceRegistry.mjs';

const schemaUrl = new URL('../schemas/source-registry.schema.json', import.meta.url);
const schema = JSON.parse(readFileSync(schemaUrl, 'utf8'));

test('source registry schema uses JSON Schema 2020-12 and matches the runtime default', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.deepEqual(schema.default, DEFAULT_SOURCE_REGISTRY);
  assert.deepEqual(validateSourceRegistry(schema.default), []);
  assert.equal(schema.additionalProperties, false);
  assert.equal(schema.properties.endpointReference.anyOf[0].pattern, '^https://[^?#]+
});

test('source registry schema requires the complete versioned contract', () => {
  assert.deepEqual(schema.required, Object.keys(DEFAULT_SOURCE_REGISTRY));
  assert.equal(schema.properties.schemaVersion.const, '1.0.0');
  assert.deepEqual(schema.properties.strategyStatus.enum, ['NOT_SELECTED', 'SELECTED']);
  assert.deepEqual(schema.properties.connectorStatus.enum, ['NOT_CONFIGURED', 'CONFIGURED', 'CONNECTED']);
});

test('source registry schema declares fail-closed state constraints', () => {
  assert.ok(Array.isArray(schema.allOf));
  assert.ok(schema.allOf.length >= 2);
  const serialized = JSON.stringify(schema.allOf);
  assert.ok(serialized.includes('NOT_SELECTED'));
  assert.ok(serialized.includes('NOT_CONFIGURED'));
  assert.ok(serialized.includes('CONNECTED'));
  assert.ok(serialized.includes('secret://'));
});

test('source registry schema contains no raw credential field', () => {
  assert.equal(Object.hasOwn(schema.properties, 'apiKey'), false);
  assert.equal(Object.hasOwn(schema.default, 'apiKey'), false);
  assert.equal(schema.default.ingestionEnabled, false);
});
);
});

test('source registry schema requires the complete versioned contract', () => {
  assert.deepEqual(schema.required, Object.keys(DEFAULT_SOURCE_REGISTRY));
  assert.equal(schema.properties.schemaVersion.const, '1.0.0');
  assert.deepEqual(schema.properties.strategyStatus.enum, ['NOT_SELECTED', 'SELECTED']);
  assert.deepEqual(schema.properties.connectorStatus.enum, ['NOT_CONFIGURED', 'CONFIGURED', 'CONNECTED']);
});

test('source registry schema declares fail-closed state constraints', () => {
  assert.ok(Array.isArray(schema.allOf));
  assert.ok(schema.allOf.length >= 2);
  const serialized = JSON.stringify(schema.allOf);
  assert.ok(serialized.includes('NOT_SELECTED'));
  assert.ok(serialized.includes('NOT_CONFIGURED'));
  assert.ok(serialized.includes('CONNECTED'));
  assert.ok(serialized.includes('secret://'));
});

test('source registry schema contains no raw credential field', () => {
  assert.equal(Object.hasOwn(schema.properties, 'apiKey'), false);
  assert.equal(Object.hasOwn(schema.default, 'apiKey'), false);
  assert.equal(schema.default.ingestionEnabled, false);
});
