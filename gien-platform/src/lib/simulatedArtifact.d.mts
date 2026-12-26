export type ArtifactLifecycleStatus =
  | 'PROPOSED'
  | 'IMPLEMENTED'
  | 'TESTED'
  | 'DEPLOYED';

export interface SimulatedArtifact<T extends Record<string, unknown>> {
  artifactType: string;
  dataStatus: 'SIMULATED';
  lifecycleStatus: ArtifactLifecycleStatus;
  provenance: {
    status: 'SIMULATED';
    sourceId: string | null;
    reason: string;
    [key: string]: unknown;
  };
  disclaimer: string;
  record: T;
}

export declare function createSimulatedArtifact<T extends Record<string, unknown>>(input: {
  artifactType: string;
  lifecycleStatus?: ArtifactLifecycleStatus;
  provenance: SimulatedArtifact<T>['provenance'];
  record: T;
}): Readonly<SimulatedArtifact<T>>;
