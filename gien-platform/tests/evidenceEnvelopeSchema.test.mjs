import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createEvidenceEnvelope } from '../src/lib/evidenceEnvelope.mjs';

const schemaUrl = new URL('../schemas/evidence-envelope.schema.json', import.meta.url);
const schema = JSON.parse(readFileSync(schemaUrl, 'utf8'));

test('evidence envelope schema uses JSON Schema Draft 2020-12', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(schema.required, [
    'schemaVersion', 'evidenceId', 'source', 'timestamps', 'content',
    'privacy', 'retention', 'lineage', 'verification', 'lifecycleStatus',
  ]);
});

test('schema keeps authority, permission, privacy, verification, and lifecycle claims unpromoted', () => {
  assert.equal(schema.$defs.source.properties.authorityStatus.const, 'NOT_ASSESSED');
  assert.equal(schema.$defs.source.properties.permissionStatus.const, 'NOT_ASSESSED');
  assert.equal(schema.$defs.privacy.properties.scanStatus.const, 'NOT_RUN');
  assert.equal(schema.$defs.privacy.properties.redactionStatus.const, 'NOT_ASSESSED');
  assert.equal(schema.$defs.verification.properties.status.const, 'UNVERIFIED');
  assert.equal(schema.properties.lifecycleStatus.const, 'DRAFT');
});

test('schema documents SHA-256 and SHA-384 digest formats and explicit trust boundary', () => {
  assert.deepEqual(schema.$defs.content.properties.digestAlgorithm.enum, ['SHA-256', 'SHA-384']);
  assert.match(schema.description, /does not .* verify content bytes or signatures/i);
});

test('the runtime constructor output stays inside the schema state boundary', () => {
  const input = {
    evidenceId: 'evd_20261224_schema_001',
    source: {
      sourceSystemId: 'internal-policy-corpus',
      sourceRecordId: 'policy-001',
      sourceRevision: 'rev-3',
      sourceLocator: 'urn:gien:policy:policy-001:rev-3',
    },
    timestamps: {
      observedAt: '2026-12-24T08:50:00.000Z',
      retrievedAt: '2026-12-24T08:52:00.000Z',
      processedAt: '2026-12-24T08:54:00.000Z',
    },
    content: {
      mediaType: 'application/pdf',
      byteLength: 256,
      digestAlgorithm: 'SHA-256',
      digestValue: 'c'.repeat(64),
    },
    privacy: {
      classification: 'INTERNAL',
      processingPurpose: 'Internal governance review',
      jurisdiction: 'MM',
    },
    retention: { policyRef: 'gien-retention-1' },
    lineage: { parentEvidenceIds: [], transformations: [] },
  };
  const envelope = createEvidenceEnvelope(input);
  assert.equal(envelope.verification.status, schema.$defs.verification.properties.status.const);
  assert.equal(envelope.lifecycleStatus, schema.properties.lifecycleStatus.const);
  assert.equal(envelope.source.authorityStatus, schema.$defs.source.properties.authorityStatus.const);
});


test('UTC timestamp schema pattern matches canonical timestamps and rejects non-timestamps', () => {
  const timestampPattern = new RegExp(schema.$defs.utcTimestamp.pattern);

  assert.equal(timestampPattern.test('2026-12-24T08:54:00.000Z'), true);
  assert.equal(timestampPattern.test('not-a-timestamp'), false);
  assert.equal(timestampPattern.test('2026-12-24T08:54:00Z'), false);
});
