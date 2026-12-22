const VALID_STATUSES = new Set([
  'SIMULATED',
  'REPORTED',
  'LIVE_VERIFIED',
  'UNVERIFIED',
  'STALE',
  'UNAVAILABLE',
]);

const ISO_UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function timestampMs(value) {
  if (typeof value !== 'string' || !ISO_UTC_TIMESTAMP.test(value)) return null;
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) return null;
  return new Date(milliseconds).toISOString() === value ? milliseconds : null;
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function nowMilliseconds(now) {
  if (now instanceof Date) return Number.isFinite(now.getTime()) ? now.getTime() : null;
  return timestampMs(now);
}

export const SIMULATED_PROVENANCE = Object.freeze({
  status: 'SIMULATED',
  sourceId: 'bundled-fixture-corpus',
  observedAt: null,
  receivedAt: null,
  verificationId: null,
  verificationMethod: null,
  freshnessDeadline: null,
  reason: 'Bundled deterministic demonstration fixtures; not observed telemetry.',
});

/**
 * Resolve provenance for display in the browser.
 *
 * The browser never promotes LIVE_VERIFIED. Only a trusted backend may
 * validate signed receipts and issue an authenticated verification result.
 * This frontend deliberately has no such verifier, so client-supplied
 * verification metadata remains an unverified claim.
 */
export function resolveProvenanceStatus(provenance, now = new Date()) {
  if (!provenance || typeof provenance !== 'object' || Array.isArray(provenance)) {
    return 'UNVERIFIED';
  }

  const { status } = provenance;
  if (typeof status !== 'string' || !VALID_STATUSES.has(status)) return 'UNVERIFIED';
  if (!nonEmptyString(provenance.reason)) return 'UNVERIFIED';

  if (status === 'SIMULATED') {
    return nonEmptyString(provenance.sourceId) ? 'SIMULATED' : 'UNVERIFIED';
  }

  if (status === 'UNAVAILABLE' || status === 'STALE' || status === 'UNVERIFIED') {
    return status;
  }

  const nowMs = nowMilliseconds(now);
  const observedMs = timestampMs(provenance.observedAt);
  const receivedMs = timestampMs(provenance.receivedAt);
  const deadlineMs = timestampMs(provenance.freshnessDeadline);

  if (
    !nonEmptyString(provenance.sourceId) ||
    nowMs === null ||
    observedMs === null ||
    receivedMs === null ||
    deadlineMs === null ||
    receivedMs < observedMs
  ) {
    return 'UNVERIFIED';
  }

  if (deadlineMs <= receivedMs) return 'STALE';
  if (observedMs > nowMs || receivedMs > nowMs) return 'UNVERIFIED';
  if (nowMs >= deadlineMs) return 'STALE';

  if (status === 'LIVE_VERIFIED') return 'UNVERIFIED';
  return 'REPORTED';
}

/**
 * Backward-compatible export name used by existing display components.
 */
export function getProvenanceStatus(provenance, now = new Date()) {
  return resolveProvenanceStatus(provenance, now);
}
