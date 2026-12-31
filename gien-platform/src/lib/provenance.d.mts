export type ProvenanceStatus =
  | 'SIMULATED'
  | 'REPORTED'
  | 'LIVE_VERIFIED'
  | 'UNVERIFIED'
  | 'STALE'
  | 'UNAVAILABLE';

export interface DataProvenance {
  status: ProvenanceStatus;
  sourceId: string | null;
  observedAt: string | null;
  receivedAt: string | null;
  verificationId: string | null;
  verificationMethod: string | null;
  freshnessDeadline: string | null;
  reason: string;
}

export const SIMULATED_PROVENANCE: Readonly<DataProvenance & { status: 'SIMULATED'; sourceId: string; reason: string }>;

export function resolveProvenanceStatus(
  provenance: Partial<DataProvenance> | null | undefined,
  now?: Date | string,
): ProvenanceStatus;

export function getProvenanceStatus(
  provenance: Partial<DataProvenance> | null | undefined,
  now?: Date | string,
): ProvenanceStatus;
