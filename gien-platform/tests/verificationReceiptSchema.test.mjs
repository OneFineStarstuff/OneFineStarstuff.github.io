import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const schemaUrl = new URL('../schemas/verification-receipt.schema.json', import.meta.url);
const schema = JSON.parse(readFileSync(schemaUrl, 'utf8'));

test('verification receipt schema uses JSON Schema 2020-12 and rejects unknown fields', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(schema.required, [
    'schemaVersion',
    'receiptId',
    'issuer',
    'audience',
    'issuedAt',
    'expiresAt',
    'requestBinding',
    'evidenceBinding',
    'verification',
    'signature',
  ]);
});

test('receipt binds to an exact evidence envelope revision and digest', () => {
  const binding = schema.$defs.evidenceBinding;
  assert.equal(binding.additionalProperties, false);
  assert.deepEqual(binding.required, [
    'evidenceId',
    'sourceSystemId',
    'sourceRecordId',
    'sourceRevision',
    'digestAlgorithm',
    'digestValue',
  ]);
  assert.deepEqual(binding.properties.digestAlgorithm.enum, ['SHA-256', 'SHA-384']);
});

test('receipt requires a named issuer, explicit audience, and one-time request challenge', () => {
  assert.equal(schema.$defs.issuer.additionalProperties, false);
  assert.deepEqual(schema.$defs.issuer.required, ['serviceId', 'trustDomain']);
  assert.equal(schema.properties.audience.minItems, 1);
  assert.equal(schema.$defs.requestBinding.additionalProperties, false);
  assert.ok(schema.$defs.requestBinding.properties.nonce.minLength >= 32);
});

test('signature contract fixes canonical payload format and protects header metadata', () => {
  const signature = schema.$defs.signature;
  assert.equal(signature.additionalProperties, false);
  assert.equal(signature.properties.format.const, 'JWS_COMPACT');
  assert.equal(signature.properties.payloadCanonicalization.const, 'RFC8785_JCS');
  assert.deepEqual(signature.required, [
    'format',
    'payloadCanonicalization',
    'protectedHeader',
    'signatureValue',
  ]);
  assert.equal(signature.$comment?.includes('asymmetric'), true);
});

test('verification outcome and individual checks use closed vocabularies', () => {
  assert.deepEqual(
    schema.$defs.verification.properties.outcome.enum,
    ['VERIFIED', 'REJECTED', 'INDETERMINATE'],
  );
  assert.deepEqual(
    schema.$defs.verification.properties.checks.items.properties.result.enum,
    ['PASS', 'FAIL', 'NOT_RUN', 'NOT_APPLICABLE'],
  );
  assert.equal(schema.$defs.verification.properties.checks.maxItems, 32);
});

test('receipt contract forbids client authority and embedded private signing material', () => {
  const serialized = JSON.stringify(schema);
  assert.doesNotMatch(serialized, /privateKey|secretKey|clientTrusted|browserVerified/i);
  assert.equal(schema.description.includes('does not verify signatures by itself'), true);
});

test('browser evidence-envelope module exposes no receipt promotion function', () => {
  const runtimeUrl = new URL('../src/lib/evidenceEnvelope.mjs', import.meta.url);
  const runtime = readFileSync(runtimeUrl, 'utf8');
  assert.doesNotMatch(runtime, /export function (?:accept|verify|promote).*Receipt/i);
});
