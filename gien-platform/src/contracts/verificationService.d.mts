/**
 * Server-only ports for the proposed GIEN verification API.
 *
 * This file is a type contract, not a running backend implementation.
 * Principal fields MUST be constructed by authentication middleware after
 * validating the bearer token; callers MUST NOT construct this object from
 * request-body fields.
 */

export type VerificationAction = 'evidence:verify' | 'evidence:read';
export type VerificationRequestState = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
export type VerificationOutcome = 'VERIFIED' | 'REJECTED' | 'INDETERMINATE';
export type EvidenceVerificationStatus =
  | 'UNVERIFIED'
  | 'VERIFIED'
  | 'REJECTED'
  | 'INDETERMINATE'
  | 'STALE';

export interface AuthenticatedVerificationPrincipal {
  readonly subject: string;
  readonly issuer: string;
  readonly audiences: readonly string[];
  readonly scopes: readonly string[];
  readonly tokenId: string;
  /** Server-derived tenant context from issuer/claim mapping; never copied from the request body. */
  readonly tenantContext: string;
}

export interface RequestVerificationCommand {
  readonly principal: AuthenticatedVerificationPrincipal;
  readonly evidenceId: string;
  /** Opaque revision token obtained from the trusted evidence API. */
  readonly expectedEvidenceRevision: string;
  /** Server-allow-listed policy identifier; policy content is never caller supplied. */
  readonly policyId: string;
  /** Idempotency key, distinct from the verifier's one-time signing challenge nonce. */
  readonly idempotencyKey: string;
}

export interface VerificationRequestAccepted {
  readonly requestId: string;
  readonly evidenceId: string;
  readonly state: 'QUEUED';
  readonly acceptedAt: string;
  readonly pollAfterSeconds: number;
  readonly statusUrl: string;
}

export interface VerificationRequestSnapshot {
  readonly requestId: string;
  readonly evidenceId: string;
  readonly state: VerificationRequestState;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly verificationOutcome?: VerificationOutcome;
  readonly receiptId?: string;
}

export interface EvidenceVerificationProjection {
  readonly evidenceId: string;
  readonly status: EvidenceVerificationStatus;
  readonly evaluatedAt: string;
  readonly receipt?: Readonly<{
    receiptId: string;
    issuedAt: string;
    expiresAt: string;
    policyId: string;
    policyVersion: string;
    auditReference: string;
  }>;
}

export interface VerificationServicePort {
  requestVerification(
    command: RequestVerificationCommand,
  ): Promise<VerificationRequestAccepted>;

  getVerificationRequest(input: {
    readonly principal: AuthenticatedVerificationPrincipal;
    readonly requestId: string;
  }): Promise<VerificationRequestSnapshot>;

  getEvidenceVerification(input: {
    readonly principal: AuthenticatedVerificationPrincipal;
    readonly evidenceId: string;
  }): Promise<EvidenceVerificationProjection>;
}

export interface VerificationAuthorizationPort {
  assertAuthorized(input: {
    readonly principal: AuthenticatedVerificationPrincipal;
    readonly action: VerificationAction;
    readonly evidenceId: string;
  }): Promise<void>;
}

/**
 * There is deliberately no public method for setting, promoting, or patching
 * an evidence verification status. The trusted backend derives its projection
 * from verified receipts and append-only verification events.
 */
