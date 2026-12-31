const ALLOWED_KEYS = new Set([
  'schemaVersion',
  'strategyStatus',
  'connectorStatus',
  'ingestionEnabled',
  'sourceSystemId',
  'endpointReference',
  'credentialReference',
  'healthCheckAt',
  'lastSuccessfulSyncAt',
  'reason',
]);

const STRATEGY_STATES = new Set(['NOT_SELECTED', 'SELECTED']);
const CONNECTOR_STATES = new Set(['NOT_CONFIGURED', 'CONFIGURED', 'CONNECTED']);
const SOURCE_ID = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const SECRET_REFERENCE = /^secret:\/\/[A-Za-z0-9._/-]{2,160}$/;
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function isCanonicalUtcTimestamp(value) {
  if (typeof value !== 'string' || !UTC_TIMESTAMP.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function isHttpsEndpoint(value) {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && Boolean(url.hostname) && !url.username && !url.password && !value.includes('?') && !value.includes('#');
  } catch {
    return false;
  }
}

export const DEFAULT_SOURCE_REGISTRY = Object.freeze({
  schemaVersion: '1.0.0',
  strategyStatus: 'NOT_SELECTED',
  connectorStatus: 'NOT_CONFIGURED',
  ingestionEnabled: false,
  sourceSystemId: null,
  endpointReference: null,
  credentialReference: null,
  healthCheckAt: null,
  lastSuccessfulSyncAt: null,
  reason: 'Source strategy has not been selected; no connector, telemetry backend, or ingestion job is configured.',
});

/**
 * Validates source-connector configuration metadata only. This is not an
 * authentication boundary, a secrets manager, or an evidence verifier.
 */
export function validateSourceRegistry(registry) {
  const errors = [];
  if (!registry || typeof registry !== 'object' || Array.isArray(registry)) {
    return ['source registry must be an object'];
  }

  for (const key of Object.keys(registry)) {
    if (!ALLOWED_KEYS.has(key)) errors.push('unexpected field: ' + key);
  }
  for (const key of ALLOWED_KEYS) {
    if (!(key in registry)) errors.push('missing field: ' + key);
  }
  if (errors.length > 0) return errors;

  if (registry.schemaVersion !== '1.0.0') errors.push('schemaVersion must be 1.0.0');
  if (!STRATEGY_STATES.has(registry.strategyStatus)) errors.push('strategyStatus is invalid');
  if (!CONNECTOR_STATES.has(registry.connectorStatus)) errors.push('connectorStatus is invalid');
  if (typeof registry.ingestionEnabled !== 'boolean') errors.push('ingestionEnabled must be boolean');
  if (typeof registry.reason !== 'string' || registry.reason.trim().length === 0) errors.push('reason must be non-empty');

  const nullableFields = ['sourceSystemId', 'endpointReference', 'credentialReference', 'healthCheckAt', 'lastSuccessfulSyncAt'];
  for (const field of nullableFields) {
    if (registry[field] !== null && typeof registry[field] !== 'string') {
      errors.push(field + ' must be a string or null');
    }
  }

  if (registry.strategyStatus === 'NOT_SELECTED') {
    if (registry.connectorStatus !== 'NOT_CONFIGURED') errors.push('connectorStatus must be NOT_CONFIGURED until a strategy is selected');
    if (registry.ingestionEnabled !== false) errors.push('ingestionEnabled must be false until a strategy is selected');
    for (const field of nullableFields) {
      if (registry[field] !== null) errors.push(field + ' must be null until a strategy is selected');
    }
  }

  if (registry.strategyStatus === 'SELECTED') {
    if (typeof registry.sourceSystemId !== 'string' || !SOURCE_ID.test(registry.sourceSystemId)) {
      errors.push('sourceSystemId must be a stable lowercase identifier');
    }
    if (registry.connectorStatus === 'NOT_CONFIGURED') {
      if (registry.endpointReference !== null || registry.credentialReference !== null) {
        errors.push('endpointReference and credentialReference must remain null while connector is NOT_CONFIGURED');
      }
      if (registry.ingestionEnabled) errors.push('ingestionEnabled must be false while connector is NOT_CONFIGURED');
    }
    if (registry.connectorStatus === 'CONFIGURED' || registry.connectorStatus === 'CONNECTED') {
      if (!isHttpsEndpoint(registry.endpointReference)) {
        errors.push('endpointReference must be an HTTPS URL without embedded credentials, query strings, or fragments');
      }
      if (typeof registry.credentialReference !== 'string' || !SECRET_REFERENCE.test(registry.credentialReference)) {
        errors.push('credentialReference must be a secret:// vault reference, never a raw credential');
      }
    }
    if (registry.connectorStatus !== 'CONNECTED' && registry.ingestionEnabled) {
      errors.push('ingestionEnabled may be true only when connectorStatus is CONNECTED');
    }
    if (registry.connectorStatus === 'CONNECTED') {
      if (!isCanonicalUtcTimestamp(registry.healthCheckAt)) errors.push('healthCheckAt must be a canonical UTC timestamp for a connected connector');
      if (!isCanonicalUtcTimestamp(registry.lastSuccessfulSyncAt)) errors.push('lastSuccessfulSyncAt must be a canonical UTC timestamp for a connected connector');
      if (isCanonicalUtcTimestamp(registry.healthCheckAt) && isCanonicalUtcTimestamp(registry.lastSuccessfulSyncAt) && Date.parse(registry.lastSuccessfulSyncAt) > Date.parse(registry.healthCheckAt)) {
        errors.push('lastSuccessfulSyncAt cannot be later than healthCheckAt');
      }
    }
  }

  return errors;
}

/**
 * Describes connector configuration readiness only; CONNECTED does not mean
 * records are authentic, fresh, lawful to process, or cryptographically verified.
 */
export function resolveConnectorReadiness(registry) {
  const errors = validateSourceRegistry(registry);
  if (errors.length > 0) return 'UNVERIFIED';
  if (registry.strategyStatus === 'NOT_SELECTED' || registry.connectorStatus === 'NOT_CONFIGURED') {
    return 'NOT_CONFIGURED';
  }
  if (registry.connectorStatus === 'CONFIGURED') return 'CONFIGURATION_REQUIRED';
  return 'CONNECTED';
}
