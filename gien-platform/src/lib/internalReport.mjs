const AUDIENCE_PROFILES = new Set(['g-sifi', 'engineer', 'executive']);
const CLASSIFICATION_LABELS = new Set([
  'INTERNAL-DEMO',
  'INTERNAL-REVIEW',
  'SYNTHETIC-ONLY',
]);
const PRESENTATION_LAYERS = new Set(['executive', 'engineering', 'crypto']);
const ISO_UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function isCanonicalUtcTimestamp(value) {
  if (typeof value !== 'string' || !ISO_UTC_TIMESTAMP.test(value)) return false;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === value;
}

export function createInternalSimulationReportMetadata({
  generatedAt = new Date().toISOString(),
  audienceProfile = 'executive',
  presentationLayer = 'executive',
  classificationLabel = 'INTERNAL-REVIEW',
  sourceId = 'bundled-fixture-corpus',
} = {}) {
  if (!isCanonicalUtcTimestamp(generatedAt)) {
    throw new TypeError('generatedAt must be a valid ISO-8601 UTC timestamp');
  }
  if (!AUDIENCE_PROFILES.has(audienceProfile)) {
    throw new TypeError('audienceProfile must be an internal review profile');
  }
  if (!PRESENTATION_LAYERS.has(presentationLayer)) {
    throw new TypeError('presentationLayer must be a supported descriptive layer');
  }
  if (!CLASSIFICATION_LABELS.has(classificationLabel)) {
    throw new TypeError('classificationLabel must be an internal display label');
  }
  if (typeof sourceId !== 'string' || sourceId.trim().length === 0) {
    throw new TypeError('sourceId must be a non-empty string');
  }

  return Object.freeze({
    schemaVersion: '1.0.0',
    artifactType: 'GIEN_INTERNAL_SIMULATION_REPORT',
    audienceScope: 'INTERNAL_ONLY',
    audienceProfile,
    presentationLayer,
    presentationLayerSemantics: 'Descriptive label only; it does not filter or redact report content.',
    classificationLabel,
    classificationSemantics:
      'Display label only; it does not enforce authorization, access control, or redaction.',
    dataStatus: 'SIMULATED',
    sourceIds: Object.freeze([sourceId]),
    generatedAt,
    reportingWindow: null,
    disclaimer:
      'Synthetic demonstration report. It is not observed telemetry, verified evidence, a compliance determination, or a regulatory submission.',
  });
}

export function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
