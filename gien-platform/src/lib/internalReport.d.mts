export type InternalAudienceProfile = 'g-sifi' | 'engineer' | 'executive';
export type InternalPresentationLayer = 'executive' | 'engineering' | 'crypto';
export type InternalClassificationLabel =
  | 'INTERNAL-DEMO'
  | 'INTERNAL-REVIEW'
  | 'SYNTHETIC-ONLY';

export interface InternalSimulationReportMetadata {
  schemaVersion: '1.0.0';
  artifactType: 'GIEN_INTERNAL_SIMULATION_REPORT';
  audienceScope: 'INTERNAL_ONLY';
  audienceProfile: InternalAudienceProfile;
  presentationLayer: InternalPresentationLayer;
  presentationLayerSemantics: string;
  classificationLabel: InternalClassificationLabel;
  classificationSemantics: string;
  dataStatus: 'SIMULATED';
  sourceIds: readonly string[];
  generatedAt: string;
  reportingWindow: null;
  disclaimer: string;
}

export declare function createInternalSimulationReportMetadata(input?: {
  generatedAt?: string;
  audienceProfile?: InternalAudienceProfile;
  presentationLayer?: InternalPresentationLayer;
  classificationLabel?: InternalClassificationLabel;
  sourceId?: string;
}): Readonly<InternalSimulationReportMetadata>;

export declare function escapeHtml(value: unknown): string;
