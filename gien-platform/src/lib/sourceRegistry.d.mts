export type SourceStrategyStatus = 'NOT_SELECTED' | 'SELECTED';
export type ConnectorStatus = 'NOT_CONFIGURED' | 'CONFIGURED' | 'CONNECTED';
export type ConnectorReadiness = 'NOT_CONFIGURED' | 'CONFIGURATION_REQUIRED' | 'CONNECTED' | 'UNVERIFIED';

export interface SourceRegistry {
  schemaVersion: '1.0.0';
  strategyStatus: SourceStrategyStatus;
  connectorStatus: ConnectorStatus;
  ingestionEnabled: boolean;
  sourceSystemId: string | null;
  endpointReference: string | null;
  credentialReference: string | null;
  healthCheckAt: string | null;
  lastSuccessfulSyncAt: string | null;
  reason: string;
}

export const DEFAULT_SOURCE_REGISTRY: Readonly<SourceRegistry>;

/** Validates configuration metadata only; it is not an authentication or evidence-verification boundary. */
export function validateSourceRegistry(registry: unknown): string[];

/** CONNECTED describes connector readiness only and does not verify the records it may return. */
export function resolveConnectorReadiness(registry: unknown): ConnectorReadiness;
