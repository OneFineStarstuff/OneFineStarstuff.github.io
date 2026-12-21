import { Link } from 'react-router-dom';
import { ArrowRight, Landmark, ShieldCheck, Scale, Activity } from 'lucide-react';
import { DOSSIER_355 } from '../data/dossier-2026-355';
import { Role } from '../types/gien';

interface Props { role: Role; }

export default function Dashboard({ role }: Props) {
  const d = DOSSIER_355;
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Executive Summary - GIEN Supervisory Console</h1>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        DEMONSTRATION DATA — shared immutable snapshot: {d.dossierId} ({d.window}). This is not live telemetry or an independent verification.
      </p>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-lg border border-green-300 dark:border-green-700 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Systemic risk</p>
          <p className="text-2xl font-bold font-mono">G-SRI {d.indices[1].value}</p>
          <p className="text-sm text-slate-600 dark:text-slate-300">{d.indices[1].note}</p>
        </div>
        <div className="rounded-lg border border-green-300 dark:border-green-700 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Evidence &amp; sealing</p>
          <p className="text-2xl font-bold font-mono">{d.artefacts} artifacts</p>
          <p className="text-sm text-slate-600 dark:text-slate-300">{d.domains[3].note}</p>
        </div>
        <div className="rounded-lg border border-green-300 dark:border-green-700 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Model provenance</p>
          <p className="text-2xl font-bold font-mono">{d.domains[5].status}</p>
          <p className="text-sm text-slate-600 dark:text-slate-300">{d.domains[5].note}</p>
        </div>
      </div>
      <div className="flex flex-wrap gap-4">
        <Link to="/briefing" className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-slate-900 text-white dark:bg-white dark:text-slate-900 font-medium">
          Open the daily brief <ArrowRight size={16} />
        </Link>
        <Link to="/compliance" className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm font-medium">
          <Scale size={16} /> Compliance reference (18 illustrative entries)
        </Link>
        <Link to="/drills" className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm font-medium">
          <Activity size={16} /> Drills register
        </Link>
        <span className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm">
          <ShieldCheck size={16} /> {d.continuityProtocols}
        </span>
        <span className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm">
          <Landmark size={16} /> Alert level: {d.alertLevel}
        </span>
      </div>
      {role === 'educational' && (
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Learning path: start with the daily brief, then open an evidence drawer on any index to see how it
          maps to control domains and a sealed artefact, run the Merkle inspector, and browse the compliance
          matrix and drills register.
        </p>
      )}
    </div>
  );
}
