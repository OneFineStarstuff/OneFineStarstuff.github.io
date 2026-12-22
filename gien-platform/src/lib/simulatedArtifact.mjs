const LIFECYCLE_STATUSES = new Set([
  'PROPOSED',
  'IMPLEMENTED',
  'TESTED',
  'DEPLOYED',
]);

const DISCLAIMER =
  'Synthetic demonstration artifact; not an observed record, verified evidence, or a compliance determination.';

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Wrap a fictional demonstrator record in an explicit simulation envelope.
 * The lifecycle label is intentionally separate from data provenance.
 */
export function createSimulatedArtifact({
  artifactType,
  lifecycleStatus = 'PROPOSED',
  provenance,
  record,
}) {
  if (!nonEmptyString(artifactType)) {
    throw new TypeError('artifactType must be a non-empty string');
  }

  if (!LIFECYCLE_STATUSES.has(lifecycleStatus)) {
    throw new TypeError('lifecycleStatus must be a supported lifecycle status');
  }

  if (
    !provenance ||
    typeof provenance !== 'object' ||
    provenance.status !== 'SIMULATED' ||
    !nonEmptyString(provenance.sourceId) ||
    !nonEmptyString(provenance.reason)
  ) {
    throw new TypeError('A simulated artifact requires SIMULATED provenance');
  }

  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new TypeError('record must be a non-null object');
  }

  return Object.freeze({
    artifactType,
    dataStatus: 'SIMULATED',
    lifecycleStatus,
    provenance,
    disclaimer: DISCLAIMER,
    record,
  });
}
