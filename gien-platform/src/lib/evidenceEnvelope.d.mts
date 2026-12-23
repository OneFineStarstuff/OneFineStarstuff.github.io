export type EvidenceDigestAlgorithm = 'SHA-256' | 'SHA-384';
export type EvidenceClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

export interface EvidenceEnvelopeInput {
  evidenceId: string;
  source: {
    sourceSystemId: string;
    sourceRecordId: string;
    sourceRevision: string;
    sourceLocator: string;
  };
  timestamps: {
    observedAt: string;
    retrievedAt: string;
    processedAt: string;
  };
  content: {
    mediaType: string;
    byteLength: number;
    digestAlgorithm: EvidenceDigestAlgorithm;
    digestValue: string;
  };
  privacy: {
    classification: EvidenceClassification;
    processingPurpose: string;
    jurisdiction: string;
  };
  retention: {
    policyRef: string;
  };
  lineage: {
    parentEvidenceIds: string[];
    transformations: Array<{
      toolId: string;
      version: string;
      executedAt: string;
    }>;
  };
}

export interface EvidenceEnvelope {
  readonly schemaVersion: '1.0.0';
  readonly evidenceId: string;
  readonly source: Readonly<EvidenceEnvelopeInput['source'] & {
    authorityStatus: 'NOT_ASSESSED';
    permissionStatus: 'NOT_ASSESSED';
  }>;
  readonly timestamps: Readonly<EvidenceEnvelopeInput['timestamps']>;
  readonly content: Readonly<EvidenceEnvelopeInput['content']>;
  readonly privacy: Readonly<EvidenceEnvelopeInput['privacy'] & {
    scanStatus: 'NOT_RUN';
    redactionStatus: 'NOT_ASSESSED';
  }>;
  readonly retention: Readonly<EvidenceEnvelopeInput['retention']>;
  readonly lineage: Readonly<{
    parentEvidenceIds: readonly string[];
    transformations: readonly Readonly<{
      toolId: string;
      version: string;
      executedAt: string;
    }>[];
  }>;
  readonly verification: Readonly<{
    status: 'UNVERIFIED';
    method: null;
    receiptId: null;
    verifiedAt: null;
    reason: string;
  }>;
  readonly lifecycleStatus: 'DRAFT';
}

export declare function createEvidenceEnvelope(
  input: EvidenceEnvelopeInput,
): EvidenceEnvelope;

/** Structural and demonstrator-state validation only; not cryptographic or storage verification. */
export declare function validateEvidenceEnvelope(envelope: unknown): string[];


/**
 * Validates a complete in-memory evidence snapshot for unique IDs, present
 * parents, acyclic lineage, and parent-before-child processing chronology.
 * Snapshots are limited to 10,000 envelopes and 100,000 lineage references.
 * This is structural validation only, not persistence or cryptographic proof.
 */
export declare function validateEvidenceEnvelopeGraph(envelopes: unknown): string[];
