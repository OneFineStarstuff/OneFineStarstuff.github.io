export type ProvenanceStatus =
  | 'SIMULATED'
  | 'LIVE-VERIFIED'
  | 'REPORTED'
  | 'PROPOSED'
  | 'STALE'
  | 'UNAVAILABLE'
  | 'UNVERIFIED';

export interface DataProvenance {
  state: ProvenanceStatus;
  source: string;
  evidenceRef: string | null;
  observedAt: string | null;
  verifiedAt: string | null;
  verifier: string | null;
}

export const SIMULATED_PROVENANCE: Readonly<DataProvenance>;

export function getProvenanceStatus(
  provenance: Partial<DataProvenance> | null | undefined,
  options?: { now?: number; maxAgeMs?: number },
): ProvenanceStatus;
