import ComplianceMatrixTable from '../components/ComplianceMatrixTable';
import ExportMenu from '../components/ExportMenu';
import { Role } from '../types/gien';

export default function Compliance({ role }: { role: Role }) {
  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <h1 className="text-2xl font-bold">Compliance Reference — 18 illustrative entries</h1>
        <ExportMenu role={role} dataset="compliance" />
      </div>
      <ComplianceMatrixTable role={role} />
    </div>
  );
}
