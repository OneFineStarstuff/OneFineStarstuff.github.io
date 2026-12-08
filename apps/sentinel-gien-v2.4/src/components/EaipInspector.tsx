import React from 'react';
import { useFirestoreAudit } from '../hooks/useFirestoreAudit';

export const EaipInspector: React.FC = () => {
  const { records, syncMode, logAuditEvent } = useFirestoreAudit();

  return (
    <section className="bg-white p-5 rounded-lg border shadow-sm space-y-3">
      <div className="flex items-center justify-between gap-3">
        <h2 className="font-bold text-base">EAIP Agent Interoperability and Audit Demonstrator [FICTIONAL]</h2>
        <span className="text-xs font-mono px-2 py-1 rounded bg-slate-100">Persistence: {syncMode}</span>
      </div>
      <p className="text-sm text-slate-600">
        Transport and signature profiles are design references only. No EAIP agent connector or PQC signing service is configured.
      </p>
      <button
        type="button"
        onClick={() => void logAuditEvent('SIMULATED_EAIP_MANIFEST_CHECK')}
        className="px-3 py-1.5 bg-slate-900 text-white text-xs font-semibold rounded"
      >
        Record simulated manifest check
      </button>
      <p className="text-xs text-amber-800">Audit records are unsigned simulation events. Firestore append rules do not provide S3 Object Lock or independent WORM assurance.</p>
      {records.length > 0 && (
        <ul className="text-xs font-mono bg-slate-50 p-3 rounded border space-y-1">
          {records.slice(0, 5).map((record, index) => (
            <li key={`${record.timestampUtc}-${index}`}>{record.timestampUtc} · {record.action} · {record.integrityStatus}</li>
          ))}
        </ul>
      )}
    </section>
  );
};
