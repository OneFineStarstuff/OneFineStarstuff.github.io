import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const contractUrl = new URL('../contracts/verification-service.openapi.json', import.meta.url);
const portUrl = new URL('../src/contracts/verificationService.d.mts', import.meta.url);
const contract = JSON.parse(readFileSync(contractUrl, 'utf8'));
const port = readFileSync(portUrl, 'utf8');

const requestOperation = contract.paths['/v1/evidence/{evidenceId}/verification-requests'].post;
const requestSchema = contract.components.schemas.VerificationRequest;

test('verification service API uses OpenAPI 3.1 and has an explicit server-side JWT boundary', () => {
  assert.equal(contract.openapi, '3.1.0');
  assert.equal(contract.components.securitySchemes.bearerAuth.type, 'http');
  assert.equal(contract.components.securitySchemes.bearerAuth.scheme, 'bearer');
  assert.equal(contract.components.securitySchemes.bearerAuth.bearerFormat, 'JWT');
  assert.match(contract.info.description, /issuer.*audience.*expiry.*signature/i);
  assert.match(contract.info.description, /identity provider.*not selected/i);
});

test('verification request requires an authenticated principal, verification scope, and idempotency key', () => {
  assert.deepEqual(requestOperation.security, [{ bearerAuth: [] }]);
  assert.deepEqual(requestOperation['x-required-scopes'], ['evidence:verify']);
  const idempotency = requestOperation.parameters.find(parameter =>
    parameter.name === 'Idempotency-Key',
  );
  assert.ok(idempotency);
  assert.equal(idempotency.in, 'header');
  assert.equal(idempotency.required, true);
  assert.equal(requestOperation.responses['202'].description.includes('Accepted'), true);
});

test('verification request accepts only an expected immutable revision and an allow-listed policy reference', () => {
  assert.deepEqual(requestSchema.required, ['expectedEvidenceRevision', 'policyId']);
  assert.equal(requestSchema.additionalProperties, false);
  assert.equal(requestSchema.properties.expectedEvidenceRevision.type, 'string');
  assert.equal(requestSchema.properties.policyId.type, 'string');

  for (const forbidden of [
    'evidenceId', 'digestValue', 'digestAlgorithm', 'nonce', 'receipt',
    'verificationOutcome', 'status', 'tenantId', 'issuer',
  ]) {
    assert.equal(Object.hasOwn(requestSchema.properties, forbidden), false, forbidden);
  }
});

test('API returns an asynchronous request resource and provides read-only polling and projection', () => {
  assert.ok(contract.paths['/v1/verification-requests/{requestId}'].get);
  assert.deepEqual(
    Object.keys(contract.paths['/v1/verification-requests/{requestId}']),
    ['get'],
  );
  assert.deepEqual(
    Object.keys(contract.paths['/v1/evidence/{evidenceId}/verification']),
    ['get'],
  );
  assert.equal(
    contract.paths['/v1/verification-requests/{requestId}'].get['x-required-scopes'].includes('evidence:read'),
    true,
  );
  assert.equal(
    contract.paths['/v1/evidence/{evidenceId}/verification'].get['x-required-scopes'].includes('evidence:read'),
    true,
  );
  assert.equal(
    contract.components.schemas.EvidenceVerificationProjection.properties.status.enum.includes('STALE'),
    true,
  );
});

test('no public API operation accepts a receipt or mutates evidence verification state', () => {
  const operations = Object.values(contract.paths).flatMap(path =>
    Object.entries(path).filter(([method]) =>
      ['get', 'post', 'put', 'patch', 'delete'].includes(method),
    ),
  );
  const publicMethods = operations.map(([method, operation]) => ({
    method,
    operationId: operation.operationId,
  }));
  assert.equal(publicMethods.some(item =>
    /receipt|promote|setstatus|mutateverification/i.test(item.operationId ?? ''),
  ), false);
  assert.equal(operations.every(([method]) => ['get', 'post'].includes(method)), true);
  assert.equal(contract.paths['/v1/verification-requests/{requestId}'].post, undefined);
  assert.equal(contract.paths['/v1/evidence/{evidenceId}/verification'].post, undefined);
});

test('backend port exposes request and read operations without a client state setter', () => {
  assert.match(port, /interface VerificationServicePort/);
  assert.match(port, /requestVerification\(/);
  assert.match(port, /getVerificationRequest\(/);
  assert.match(port, /getEvidenceVerification\(/);
  assert.doesNotMatch(port, /setEvidenceStatus|promoteEvidence|acceptReceipt|verifyReceipt/);
  assert.match(port, /server-derived tenant/i);
});

test('HTTP error contract includes authorization, stale revision, conflict, and safe unavailability responses', () => {
  const responses = requestOperation.responses;
  for (const status of ['400', '401', '403', '404', '409', '412', '422', '429', '503']) {
    assert.ok(responses[status], status);
  }
  assert.equal(
    responses['409'].content['application/problem+json'] !== undefined,
    true,
  );
});


test('every protected verification API response disables shared and intermediary caching', () => {
  const operations = Object.values(contract.paths).flatMap(path =>
    Object.values(path).filter(operation => operation && typeof operation === 'object' && operation.responses),
  );

  assert.equal(operations.length, 3);
  for (const operation of operations) {
    for (const [status, response] of Object.entries(operation.responses)) {
      assert.deepEqual(
        response.headers?.['Cache-Control'],
        { $ref: '#/components/headers/NoStore' },
        `${operation.operationId} ${status} must require the no-store response header`,
      );
    }
  }

  assert.deepEqual(contract.components.headers.NoStore.schema, {
    type: 'string',
    const: 'no-store',
  });
});

test('accepted verification requests return only a same-origin API-relative polling path', () => {
  const accepted = contract.components.schemas.VerificationRequestAccepted;
  const expectedPattern = '^/v1/verification-requests/vrq_[a-z0-9][a-z0-9._-]{2,127}$';

  assert.equal(accepted.properties.statusUrl.format, 'uri-reference');
  assert.equal(accepted.properties.statusUrl.pattern, expectedPattern);

  const location = requestOperation.responses['202'].headers.Location.schema;
  assert.equal(location.format, 'uri-reference');
  assert.equal(location.pattern, expectedPattern);
});
