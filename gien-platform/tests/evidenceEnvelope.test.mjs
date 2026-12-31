import test from 'node:test';
import assert from 'node:assert/strict';
import { createEvidenceEnvelope, validateEvidenceEnvelope } from '../src/lib/evidenceEnvelope.mjs';

const validInput = () => ({
  evidenceId: 'evd_20261224_policy_001',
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
    byteLength: 4096,
    digestAlgorithm: 'SHA-384',
    digestValue: 'a'.repeat(96),
  },
  privacy: {
    classification: 'INTERNAL',
    processingPurpose: 'Internal governance evidence review',
    jurisdiction: 'MM',
  },
  retention: {
    policyRef: 'gien-internal-evidence-7',
  },
  lineage: {
    parentEvidenceIds: ['evd_20261223_policy_000'],
    transformations: [{
      toolId: 'pdf-text-extractor',
      version: '1.2.0',
      executedAt: '2026-12-24T08:53:00.000Z',
    }],
  },
});

test('creates a complete draft envelope with unverified trust and pending assessments', () => {
  const envelope = createEvidenceEnvelope(validInput());

  assert.equal(envelope.schemaVersion, '1.0.0');
  assert.equal(envelope.evidenceId, 'evd_20261224_policy_001');
  assert.equal(envelope.source.sourceRevision, 'rev-3');
  assert.equal(envelope.content.digestAlgorithm, 'SHA-384');
  assert.equal(envelope.content.digestValue.length, 96);
  assert.equal(envelope.source.authorityStatus, 'NOT_ASSESSED');
  assert.equal(envelope.source.permissionStatus, 'NOT_ASSESSED');
  assert.equal(envelope.privacy.scanStatus, 'NOT_RUN');
  assert.equal(envelope.privacy.redactionStatus, 'NOT_ASSESSED');
  assert.equal(envelope.verification.status, 'UNVERIFIED');
  assert.equal(envelope.verification.receiptId, null);
  assert.equal(envelope.lifecycleStatus, 'DRAFT');
  assert.deepEqual(validateEvidenceEnvelope(envelope), []);
});

test('returns a deeply frozen copy that is detached from mutable input', () => {
  const input = validInput();
  const envelope = createEvidenceEnvelope(input);

  input.source.sourceRevision = 'mutated-after-construction';
  input.lineage.parentEvidenceIds.push(envelope.evidenceId);

  assert.equal(envelope.source.sourceRevision, 'rev-3');
  assert.deepEqual(envelope.lineage.parentEvidenceIds, ['evd_20261223_policy_000']);
  assert.equal(Object.isFrozen(envelope), true);
  assert.equal(Object.isFrozen(envelope.source), true);
  assert.equal(Object.isFrozen(envelope.content), true);
  assert.equal(Object.isFrozen(envelope.lineage), true);
  assert.equal(Object.isFrozen(envelope.lineage.parentEvidenceIds), true);
  assert.throws(() => { envelope.source.sourceRevision = 'rev-4'; }, TypeError);
});

test('accepts supported digest formats but does not claim to calculate or verify them', () => {
  const sha256 = validInput();
  sha256.content.digestAlgorithm = 'SHA-256';
  sha256.content.digestValue = 'b'.repeat(64);
  assert.equal(createEvidenceEnvelope(sha256).content.digestValue.length, 64);

  const malformed = validInput();
  malformed.content.digestValue = 'not-a-digest';
  assert.throws(() => createEvidenceEnvelope(malformed), /digestValue/);
});

test('rejects timestamps that are invalid or out of chronological order', () => {
  const input = validInput();
  input.timestamps.retrievedAt = '2026-12-24T08:49:00.000Z';
  assert.throws(() => createEvidenceEnvelope(input), /timestamps/);

  const invalid = validInput();
  invalid.timestamps.processedAt = '2026-02-30T08:54:00.000Z';
  assert.throws(() => createEvidenceEnvelope(invalid), /processedAt/);
});

test('rejects unsafe source locators and unrecognized fields', () => {
  for (const sourceLocator of [
    'https://evidence.example.test/item?access_token=secret',
    'https://user:password@evidence.example.test/item',
    'urn:gien:policy:item#fragment',
  ]) {
    const input = validInput();
    input.source.sourceLocator = sourceLocator;
    assert.throws(() => createEvidenceEnvelope(input), /sourceLocator/);
  }

  const withUnknownField = validInput();
  withUnknownField.apiKey = 'never-accept-raw-credentials';
  assert.throws(() => createEvidenceEnvelope(withUnknownField), /unexpected field/);
});

test('rejects duplicate or self-referential parent lineage', () => {
  const duplicate = validInput();
  duplicate.lineage.parentEvidenceIds = ['evd_parent_001', 'evd_parent_001'];
  assert.throws(() => createEvidenceEnvelope(duplicate), /parentEvidenceIds/);

  const selfReference = validInput();
  selfReference.lineage.parentEvidenceIds = [selfReference.evidenceId];
  assert.throws(() => createEvidenceEnvelope(selfReference), /parentEvidenceIds/);
});

test('never accepts caller-supplied verification or lifecycle promotion fields', () => {
  const withVerificationClaim = validInput();
  withVerificationClaim.verification = {
    status: 'VERIFIED',
    receiptId: 'client-asserted-receipt',
  };
  assert.throws(() => createEvidenceEnvelope(withVerificationClaim), /unexpected field/);

  const withLifecycleClaim = validInput();
  withLifecycleClaim.lifecycleStatus = 'SEALED';
  assert.throws(() => createEvidenceEnvelope(withLifecycleClaim), /unexpected field/);
});
