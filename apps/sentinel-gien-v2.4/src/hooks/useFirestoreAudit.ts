import { useCallback, useState } from 'react';

export interface AuditRecord {
  action: string;
  actorRole: 'local-simulation';
  isSimulated: true;
  integrityStatus: 'UNSIGNED_SIMULATED';
  timestampUtc: string;
}

/**
 * Local demonstration log only. This hook deliberately has no Firebase or
 * remote persistence implementation until an authenticated server-side
 * evidence service and its authorization contract are independently reviewed.
 */
export function useFirestoreAudit() {
  const [records, setRecords] = useState<AuditRecord[]>([]);
  const syncMode = 'LOCAL_SIMULATION_ONLY';

  const logAuditEvent = useCallback(async (action: string) => {
    const entry: AuditRecord = {
      action: action.slice(0, 120),
      actorRole: 'local-simulation',
      isSimulated: true,
      integrityStatus: 'UNSIGNED_SIMULATED',
      timestampUtc: new Date().toISOString(),
    };
    setRecords((previous) => [entry, ...previous]);
  }, []);

  return { records, syncMode, logAuditEvent };
}
