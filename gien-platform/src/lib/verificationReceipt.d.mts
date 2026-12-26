export type VerificationOutcome = 'VERIFIED' | 'REJECTED' | 'INDETERMINATE';
export type VerificationCheckResult = 'PASS' | 'FAIL' | 'NOT_RUN' | 'NOT_APPLICABLE';
export type VerificationSignatureAlgorithm = 'EdDSA' | 'ES256' | 'PS256';

export interface VerificationReceiptCheck {
  readonly checkId:
    | 'SOURCE_AUTHORITY'
    | 'SOURCE_PERMISSION'
    | 'CONTENT_DIGEST'
    | 'SOURCE_SIGNATURE'
    | 'MALWARE_SCAN'
    | 'PRIVACY_SCAN'
    | 'RETENTION_POLICY'
    | 'LINEAGE';
  readonly result: VerificationCheckResult;
  readonly checkedAt: string;
  readonly reasonCode?: string;
}

export interface BackendVerificationReceipt {
  readonly schemaVersion: '1.0.0';
  readonly receiptId: string;
  readonly issuer: Readonly<{
    serviceId: string;
    trustDomain: string;
  }>;
  readonly audience: readonly string[];
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly requestBinding: Readonly<{
    requestId: string;
    nonce: string;
  }>;
  readonly evidenceBinding: Readonly<{
    evidenceId: string;
    sourceSystemId: string;
    sourceRecordId: string;
    sourceRevision: string;
    digestAlgorithm: 'SHA-256' | 'SHA-384';
    digestValue: string;
  }>;
  readonly verification: Readonly<{
    outcome: VerificationOutcome;
    policyId: string;
    policyVersion: string;
    evaluatedAt: string;
    checks: readonly VerificationReceiptCheck[];
  }>;
  readonly signature: Readonly<{
    format: 'JWS_COMPACT';
    payloadCanonicalization: 'RFC8785_JCS';
    protectedHeader: Readonly<{
      alg: VerificationSignatureAlgorithm;
      kid: string;
      typ: 'GIEN-Verification-Receipt+JSON';
    }>;
    signatureValue: string;
  }>;
}

/**
 * Type-only boundary. This package intentionally exposes no browser-side
 * function that verifies a receipt or promotes an evidence envelope.
 * Cryptographic verification and state transitions belong to a trusted backend.
 */
