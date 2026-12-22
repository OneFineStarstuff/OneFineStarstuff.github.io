const VALID_STATES = new Set([
  'SIMULATED',
  'LIVE-VERIFIED',
  'REPORTED',
  'PROPOSED',
  'STALE',
  'UNAVAILABLE',
  'UNVERIFIED',
]);

const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000;

export const SIMULATED_PROVENANCE = Object.freeze({
  state: 'SIMULATED',
  source: 'bundled deterministic demonstration fixtures',
  evidenceRef: null,
  observedAt: null,
  verifiedAt: null,
  verifier: null,
});

/**
 * Resolve a provenance state without promoting incomplete evidence.
 * LIVE-VERIFIED requires a concrete source, evidence reference, observation
 * timestamp, verification timestamp, and named independent verifier.
 */
export function getProvenanceStatus(provenance, options = {}) {
  if (!provenance || typeof provenance !== 'object') return 'UNVERIFIED';

  const state = provenance.state;
  if (typeof state !== 'string' || !VALID_STATES.has(state)) return 'UNVERIFIED';
  if (state !== 'LIVE-VERIFIED') return state;

  const requiredText = [
    provenance.source,
    provenance.evidenceRef,
    provenance.verifier,
  ];
  if (requiredText.some((value) => typeof value !== 'string' || value.trim() === '')) {
    return 'UNVERIFIED';
  }

  const observedAt = Date.parse(provenance.observedAt);
  const verifiedAt = Date.parse(provenance.verifiedAt);
  const now = Number.isFinite(options.now) ? options.now : Date.now();
  const maxAgeMs = Number.isFinite(options.maxAgeMs) && options.maxAgeMs >= 0
    ? options.maxAgeMs
    : DEFAULT_MAX_AGE_MS;

  if (
    !Number.isFinite(observedAt)
    || !Number.isFinite(verifiedAt)
    || observedAt > now
    || verifiedAt > now
    || verifiedAt < observedAt
  ) {
    return 'UNVERIFIED';
  }

  if (now - observedAt > maxAgeMs) return 'STALE';
  return 'LIVE-VERIFIED';
}
