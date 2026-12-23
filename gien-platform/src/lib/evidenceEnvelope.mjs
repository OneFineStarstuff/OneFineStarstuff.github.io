const EVIDENCE_ID = /^evd_[a-z0-9][a-z0-9._-]{2,127}$/;
const SOURCE_ID = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const POLICY_REFERENCE = /^[a-z0-9][a-z0-9._-]{1,127}$/;
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;
const JURISDICTION = /^(?:[A-Z]{2}|MULTI|UNKNOWN)$/;
const TRANSFORM_TOOL_ID = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const DIGEST_LENGTHS = new Map([
  ['SHA-256', 64],
  ['SHA-384', 96],
]);

const MAX_EVIDENCE_ENVELOPES = 10_000;
const MAX_LINEAGE_REFERENCES = 100_000;

const INPUT_KEYS = [
  'evidenceId',
  'source',
  'timestamps',
  'content',
  'privacy',
  'retention',
  'lineage',
];
const ENVELOPE_KEYS = [
  'schemaVersion',
  'evidenceId',
  'source',
  'timestamps',
  'content',
  'privacy',
  'retention',
  'lineage',
  'verification',
  'lifecycleStatus',
];
const SOURCE_INPUT_KEYS = [
  'sourceSystemId',
  'sourceRecordId',
  'sourceRevision',
  'sourceLocator',
];
const SOURCE_KEYS = [...SOURCE_INPUT_KEYS, 'authorityStatus', 'permissionStatus'];
const TIMESTAMP_KEYS = ['observedAt', 'retrievedAt', 'processedAt'];
const CONTENT_KEYS = ['mediaType', 'byteLength', 'digestAlgorithm', 'digestValue'];
const PRIVACY_INPUT_KEYS = ['classification', 'processingPurpose', 'jurisdiction'];
const PRIVACY_KEYS = [
  ...PRIVACY_INPUT_KEYS,
  'scanStatus',
  'redactionStatus',
];
const RETENTION_KEYS = ['policyRef'];
const LINEAGE_KEYS = ['parentEvidenceIds', 'transformations'];
const TRANSFORMATION_KEYS = ['toolId', 'version', 'executedAt'];
const VERIFICATION_KEYS = [
  'status',
  'method',
  'receiptId',
  'verifiedAt',
  'reason',
];

const TRUST_BOUNDARY_REASON =
  'No trusted server-side verification receipt is integrated into the demonstrator.';

function isRecord(value) {
  return value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function checkExactKeys(value, expectedKeys, path, errors) {
  if (!isRecord(value)) {
    errors.push(path + ' must be an object');
    return false;
  }
  const expected = new Set(expectedKeys);
  for (const key of Object.keys(value)) {
    if (!expected.has(key)) errors.push(path + ' has unexpected field: ' + key);
  }
  for (const key of expectedKeys) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) {
      errors.push(path + ' is missing field: ' + key);
    }
  }
  return true;
}

function nonEmptyString(value, maximum = 512) {
  return typeof value === 'string' &&
    value.trim().length > 0 &&
    value.length <= maximum &&
    value.trim() === value;
}

function timestampMilliseconds(value) {
  if (typeof value !== 'string' || !UTC_TIMESTAMP.test(value)) return null;
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) return null;
  return new Date(milliseconds).toISOString() === value ? milliseconds : null;
}

function validateSourceLocator(value) {
  if (!nonEmptyString(value, 2048) || value.includes('?') || value.includes('#')) {
    return false;
  }
  if (/^urn:/i.test(value)) {
    return /^urn:[A-Za-z0-9][A-Za-z0-9:._-]{1,255}$/.test(value);
  }
  try {
    const url = new URL(value);
    return url.protocol === 'https:' &&
      Boolean(url.hostname) &&
      !url.username &&
      !url.password &&
      url.search === '' &&
      url.hash === '';
  } catch {
    return false;
  }
}

function validateSource(source, errors, includeAssessment) {
  const keys = includeAssessment ? SOURCE_KEYS : SOURCE_INPUT_KEYS;
  if (!checkExactKeys(source, keys, 'source', errors)) return;
  if (!SOURCE_ID.test(source.sourceSystemId ?? '')) {
    errors.push('source.sourceSystemId must be a stable lowercase identifier');
  }
  if (!nonEmptyString(source.sourceRecordId, 256)) {
    errors.push('source.sourceRecordId must be a non-empty string up to 256 characters');
  }
  if (!nonEmptyString(source.sourceRevision, 128)) {
    errors.push('source.sourceRevision must be a non-empty string up to 128 characters');
  }
  if (!validateSourceLocator(source.sourceLocator)) {
    errors.push('source.sourceLocator must be a non-secret HTTPS URL or URN without credentials, query, or fragment');
  }
  if (includeAssessment) {
    if (source.authorityStatus !== 'NOT_ASSESSED') {
      errors.push('source.authorityStatus must remain NOT_ASSESSED in the demonstrator');
    }
    if (source.permissionStatus !== 'NOT_ASSESSED') {
      errors.push('source.permissionStatus must remain NOT_ASSESSED in the demonstrator');
    }
  }
}

function validateTimestamps(timestamps, errors) {
  if (!checkExactKeys(timestamps, TIMESTAMP_KEYS, 'timestamps', errors)) return null;
  const values = TIMESTAMP_KEYS.map(key => timestampMilliseconds(timestamps[key]));
  TIMESTAMP_KEYS.forEach((key, index) => {
    if (values[index] === null) {
      errors.push('timestamps.' + key + ' must be a canonical UTC timestamp');
    }
  });
  if (values.every(value => value !== null)) {
    if (!(values[0] <= values[1] && values[1] <= values[2])) {
      errors.push('timestamps must be ordered observedAt <= retrievedAt <= processedAt');
    }
  }
  return values;
}

function validateContent(content, errors) {
  if (!checkExactKeys(content, CONTENT_KEYS, 'content', errors)) return;
  if (!MEDIA_TYPE.test(content.mediaType ?? '')) {
    errors.push('content.mediaType must be a lowercase media type');
  }
  if (!Number.isSafeInteger(content.byteLength) || content.byteLength < 1) {
    errors.push('content.byteLength must be a positive safe integer');
  }
  const expectedLength = DIGEST_LENGTHS.get(content.digestAlgorithm);
  if (!expectedLength) {
    errors.push('content.digestAlgorithm must be SHA-256 or SHA-384');
  }
  if (
    typeof content.digestValue !== 'string' ||
    !/^[a-f0-9]+$/.test(content.digestValue) ||
    (expectedLength !== undefined && content.digestValue.length !== expectedLength)
  ) {
    errors.push('content.digestValue must be lowercase hexadecimal with the algorithm-specific length');
  }
}

function validatePrivacy(privacy, errors, includeAssessment) {
  const keys = includeAssessment ? PRIVACY_KEYS : PRIVACY_INPUT_KEYS;
  if (!checkExactKeys(privacy, keys, 'privacy', errors)) return;
  if (!['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'].includes(privacy.classification)) {
    errors.push('privacy.classification is invalid');
  }
  if (!nonEmptyString(privacy.processingPurpose, 500)) {
    errors.push('privacy.processingPurpose must be a non-empty purpose description');
  }
  if (!JURISDICTION.test(privacy.jurisdiction ?? '')) {
    errors.push('privacy.jurisdiction must be an uppercase country code, MULTI, or UNKNOWN');
  }
  if (includeAssessment) {
    if (privacy.scanStatus !== 'NOT_RUN') {
      errors.push('privacy.scanStatus must remain NOT_RUN in the demonstrator');
    }
    if (privacy.redactionStatus !== 'NOT_ASSESSED') {
      errors.push('privacy.redactionStatus must remain NOT_ASSESSED in the demonstrator');
    }
  }
}

function validateRetention(retention, errors) {
  if (!checkExactKeys(retention, RETENTION_KEYS, 'retention', errors)) return;
  if (!POLICY_REFERENCE.test(retention.policyRef ?? '')) {
    errors.push('retention.policyRef must be a stable policy reference');
  }
}

function validateLineage(lineage, evidenceId, processedAt, errors) {
  if (!checkExactKeys(lineage, LINEAGE_KEYS, 'lineage', errors)) return;
  if (!Array.isArray(lineage.parentEvidenceIds) || lineage.parentEvidenceIds.length > 100) {
    errors.push('lineage.parentEvidenceIds must be an array of at most 100 evidence identifiers');
  } else {
    const seen = new Set();
    for (const parentId of lineage.parentEvidenceIds) {
      if (typeof parentId !== 'string' || !EVIDENCE_ID.test(parentId)) {
        errors.push('lineage.parentEvidenceIds contains an invalid evidence identifier');
        continue;
      }
      if (parentId === evidenceId) errors.push('lineage.parentEvidenceIds cannot include the evidence itself');
      if (seen.has(parentId)) errors.push('lineage.parentEvidenceIds cannot contain duplicates');
      seen.add(parentId);
    }
  }

  if (!Array.isArray(lineage.transformations) || lineage.transformations.length > 50) {
    errors.push('lineage.transformations must be an array of at most 50 transformations');
    return;
  }
  const processedAtMs = timestampMilliseconds(processedAt);
  for (const [index, transformation] of lineage.transformations.entries()) {
    const path = 'lineage.transformations[' + index + ']';
    if (!checkExactKeys(transformation, TRANSFORMATION_KEYS, path, errors)) continue;
    if (!TRANSFORM_TOOL_ID.test(transformation.toolId ?? '')) {
      errors.push(path + '.toolId must be a stable lowercase identifier');
    }
    if (!nonEmptyString(transformation.version, 128)) {
      errors.push(path + '.version must be a non-empty version string');
    }
    const executedAtMs = timestampMilliseconds(transformation.executedAt);
    if (executedAtMs === null) {
      errors.push(path + '.executedAt must be a canonical UTC timestamp');
    } else if (processedAtMs !== null && executedAtMs > processedAtMs) {
      errors.push(path + '.executedAt cannot be later than timestamps.processedAt');
    }
  }
}

function validateVerification(verification, errors) {
  if (!checkExactKeys(verification, VERIFICATION_KEYS, 'verification', errors)) return;
  if (verification.status !== 'UNVERIFIED') {
    errors.push('verification.status must remain UNVERIFIED in the demonstrator');
  }
  for (const field of ['method', 'receiptId', 'verifiedAt']) {
    if (verification[field] !== null) {
      errors.push('verification.' + field + ' must be null until a trusted backend supplies a receipt');
    }
  }
  if (verification.reason !== TRUST_BOUNDARY_REASON) {
    errors.push('verification.reason must preserve the demonstrator trust-boundary disclosure');
  }
}

function validateEnvelope(envelope) {
  const errors = [];
  if (!checkExactKeys(envelope, ENVELOPE_KEYS, 'envelope', errors)) return errors;
  if (envelope.schemaVersion !== '1.0.0') errors.push('schemaVersion must be 1.0.0');
  if (!EVIDENCE_ID.test(envelope.evidenceId ?? '')) {
    errors.push('evidenceId must use the evd_ identifier format');
  }
  validateSource(envelope.source, errors, true);
  const timestamps = envelope.timestamps;
  validateTimestamps(timestamps, errors);
  validateContent(envelope.content, errors);
  validatePrivacy(envelope.privacy, errors, true);
  validateRetention(envelope.retention, errors);
  validateLineage(envelope.lineage, envelope.evidenceId, timestamps?.processedAt, errors);
  validateVerification(envelope.verification, errors);
  if (envelope.lifecycleStatus !== 'DRAFT') {
    errors.push('lifecycleStatus must remain DRAFT in the demonstrator');
  }
  return errors;
}

function validateInput(input) {
  const errors = [];
  if (!checkExactKeys(input, INPUT_KEYS, 'input', errors)) return errors;
  if (!EVIDENCE_ID.test(input.evidenceId ?? '')) {
    errors.push('evidenceId must use the evd_ identifier format');
  }
  validateSource(input.source, errors, false);
  const timestamps = input.timestamps;
  validateTimestamps(timestamps, errors);
  validateContent(input.content, errors);
  validatePrivacy(input.privacy, errors, false);
  validateRetention(input.retention, errors);
  validateLineage(input.lineage, input.evidenceId, timestamps?.processedAt, errors);
  return errors;
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

/**
 * Creates an immutable, draft-only metadata envelope.
 *
 * The digest is supplied metadata: this function validates its syntax but does
 * not read content bytes or calculate the digest. Verification, authorization,
 * privacy scanning, retention enforcement, and durable sealing are not provided.
 */
export function createEvidenceEnvelope(input) {
  const inputErrors = validateInput(input);
  if (inputErrors.length > 0) {
    throw new TypeError(inputErrors.join('; '));
  }

  const envelope = {
    schemaVersion: '1.0.0',
    evidenceId: input.evidenceId,
    source: {
      ...input.source,
      authorityStatus: 'NOT_ASSESSED',
      permissionStatus: 'NOT_ASSESSED',
    },
    timestamps: { ...input.timestamps },
    content: { ...input.content },
    privacy: {
      ...input.privacy,
      scanStatus: 'NOT_RUN',
      redactionStatus: 'NOT_ASSESSED',
    },
    retention: { ...input.retention },
    lineage: {
      parentEvidenceIds: [...input.lineage.parentEvidenceIds],
      transformations: input.lineage.transformations.map(transformation => ({
        toolId: transformation.toolId,
        version: transformation.version,
        executedAt: transformation.executedAt,
      })),
    },
    verification: {
      status: 'UNVERIFIED',
      method: null,
      receiptId: null,
      verifiedAt: null,
      reason: TRUST_BOUNDARY_REASON,
    },
    lifecycleStatus: 'DRAFT',
  };

  const envelopeErrors = validateEnvelope(envelope);
  if (envelopeErrors.length > 0) {
    throw new TypeError(envelopeErrors.join('; '));
  }

  const detachedCopy = JSON.parse(JSON.stringify(envelope));
  return deepFreeze(detachedCopy);
}

/**
 * Validates envelope structure and demonstrator state constraints only.
 * It does not authenticate the source or verify bytes, signatures, or storage.
 */
export function validateEvidenceEnvelope(envelope) {
  return validateEnvelope(envelope);
}


/**
 * Validates a complete in-memory snapshot of evidence envelopes.
 *
 * Every referenced parent must be present in the supplied snapshot. This checks
 * structural lineage consistency only; it does not prove that records were
 * persisted, that sources or digests are authentic, or that signatures verify.
 */
export function validateEvidenceEnvelopeGraph(envelopes) {
  if (!Array.isArray(envelopes)) {
    return ['envelopes must be an array representing a complete snapshot'];
  }

  if (envelopes.length > MAX_EVIDENCE_ENVELOPES) {
    return ['snapshot exceeds maximum of ' + MAX_EVIDENCE_ENVELOPES + ' evidence envelopes'];
  }

  const errors = [];
  const envelopesById = new Map();
  let lineageReferenceCount = 0;

  for (const [index, envelope] of envelopes.entries()) {
    const parentIds = envelope?.lineage?.parentEvidenceIds;
    if (Array.isArray(parentIds)) {
      lineageReferenceCount += parentIds.length;
      if (lineageReferenceCount > MAX_LINEAGE_REFERENCES) {
        errors.push(
          'snapshot exceeds maximum of ' + MAX_LINEAGE_REFERENCES + ' lineage references',
        );
        return errors;
      }
    }

    const envelopeErrors = validateEnvelope(envelope);
    for (const error of envelopeErrors) {
      errors.push('envelopes[' + index + ']: ' + error);
    }

    const evidenceId = envelope && typeof envelope === 'object'
      ? envelope.evidenceId
      : null;
    if (typeof evidenceId !== 'string' || !EVIDENCE_ID.test(evidenceId)) {
      continue;
    }
    if (envelopesById.has(evidenceId)) {
      errors.push('envelopes[' + index + '] has duplicate evidenceId: ' + evidenceId);
      continue;
    }
    envelopesById.set(evidenceId, envelope);
  }

  for (const [index, envelope] of envelopes.entries()) {
    const evidenceId = envelope && typeof envelope === 'object'
      ? envelope.evidenceId
      : null;
    if (
      typeof evidenceId !== 'string' ||
      !EVIDENCE_ID.test(evidenceId) ||
      envelopesById.get(evidenceId) !== envelope
    ) {
      continue;
    }

    const parentIds = envelope.lineage?.parentEvidenceIds;
    if (!Array.isArray(parentIds)) continue;
    const childProcessedAt = timestampMilliseconds(envelope.timestamps?.processedAt);

    for (const parentId of parentIds) {
      const parent = envelopesById.get(parentId);
      if (!parent) {
        errors.push(
          'envelopes[' + index + '].lineage.parentEvidenceIds references missing evidenceId: ' +
          parentId,
        );
        continue;
      }

      const parentProcessedAt = timestampMilliseconds(parent.timestamps?.processedAt);
      if (
        childProcessedAt !== null &&
        parentProcessedAt !== null &&
        parentProcessedAt > childProcessedAt
      ) {
        errors.push(
          'envelopes[' + index + '] cannot be processed before parent ' + parentId,
        );
      }
    }
  }

  // Iterative depth-first traversal avoids call-stack exhaustion on deep graphs.
  const visitState = new Map();
  const reportedCycles = new Set();

  for (const evidenceId of envelopesById.keys()) {
    if (visitState.get(evidenceId) === 2) continue;

    visitState.set(evidenceId, 1);
    const root = envelopesById.get(evidenceId);
    const stack = [{
      evidenceId,
      parentIds: Array.isArray(root.lineage?.parentEvidenceIds)
        ? root.lineage.parentEvidenceIds
        : [],
      nextParentIndex: 0,
    }];

    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      if (frame.nextParentIndex >= frame.parentIds.length) {
        visitState.set(frame.evidenceId, 2);
        stack.pop();
        continue;
      }

      const parentId = frame.parentIds[frame.nextParentIndex];
      frame.nextParentIndex += 1;
      if (!envelopesById.has(parentId)) continue;

      const parentState = visitState.get(parentId);
      if (parentState === 1) {
        if (!reportedCycles.has(parentId)) {
          reportedCycles.add(parentId);
          errors.push('lineage graph contains a cycle involving ' + parentId);
        }
        continue;
      }
      if (parentState === 2) continue;

      const parent = envelopesById.get(parentId);
      visitState.set(parentId, 1);
      stack.push({
        evidenceId: parentId,
        parentIds: Array.isArray(parent.lineage?.parentEvidenceIds)
          ? parent.lineage.parentEvidenceIds
          : [],
        nextParentIndex: 0,
      });
    }
  }

  return errors;
}
