const VALID_STATES = new Set([
  'SIMULATED',
  'LIVE-VERIFIED',
  'REPORTED',
  'PROPOSED',
  'STALE',
  'UNAVAILABLE',
  'UNVERIFIED',
]);

export const SIMULATED_PROVENANCE = Object.freeze({
  state: 'SIMULATED',
  source: 'bundled deterministic demonstration fixtures',
  evidenceRef: null,
  observedAt: null,
  verifiedAt: null,
  verifier: null,
});

/**
 * Resolve the evidence state for this frontend.
 *
 * The browser cannot independently establish that a claimed verifier ran.
 * Therefore a LIVE-VERIFIED claim remains UNVERIFIED until a trusted backend
 * validates a signed verification receipt and supplies a separately
 * authenticated result. Metadata presence alone is never proof.
 */
export function getProvenanceStatus(provenance) {
  if (!provenance || typeof provenance !== 'object') return 'UNVERIFIED';

  const state = provenance.state;
  if (typeof state !== 'string' || !VALID_STATES.has(state)) return 'UNVERIFIED';
  if (state === 'LIVE-VERIFIED') return 'UNVERIFIED';

  return state;
}
